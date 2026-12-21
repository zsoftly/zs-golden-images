"""Render public policies and exercise adapter rejection without running a build."""
import hashlib
import json
import os
import base64
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

import jinja2
import jinja2.nativetypes
import yaml

ROOT = Path(__file__).resolve().parents[1]


def tasks(role):
    return yaml.safe_load((ROOT / 'ansible/roles' / role / 'tasks/main.yml').read_text())


def task(role, name):
    return next(item for item in tasks(role) if item['name'] == name)


class ImagePolicyTests(unittest.TestCase):
    def test_vm_has_cloud_init_partition_and_ext4_resize_tools(self):
        data = task('image_configure', 'Install shared image packages without starting services')['ansible.builtin.apt']
        env = jinja2.nativetypes.NativeEnvironment(undefined=jinja2.StrictUndefined)
        template = env.from_string(data['name'])
        vm = template.render(golden_target='cloudstack-kvm', golden_profile='debian-13')
        lxc = template.render(golden_target='proxmox-lxc', golden_profile='debian-13')
        for package in ('cloud-guest-utils', 'e2fsprogs'):
            self.assertIn(package, vm)
            self.assertNotIn(package, lxc)

    def test_ubuntu_vm_chrony_sources_exclude_the_vendor_pool_after_upgrades(self):
        block = task('image_harden', 'Configure chrony sources on VMs')['block']
        configure = next(
            item for item in block
            if item['name'] == 'Disable Ubuntu chrony vendor pool management'
        )
        self.assertEqual(
            configure['ansible.builtin.debconf'],
            {
                'name': 'chrony',
                'question': 'chrony/configure_ubuntu_pools_in_sourcesd',
                'vtype': 'boolean',
                'value': 'false',
            },
        )
        self.assertEqual(configure['when'], "golden_profile == 'ubuntu-26.04'")
        remove = next(
            item for item in block
            if item['name'] == 'Remove the Ubuntu chrony vendor pool'
        )
        self.assertEqual(
            remove['ansible.builtin.file'],
            {
                'path': '/etc/chrony/sources.d/ubuntu-ntp-pools.sources',
                'state': 'absent',
            },
        )
        self.assertEqual(remove['when'], "golden_profile == 'ubuntu-26.04'")

    def test_vm_chrony_sources_exclude_dhcp_ntp_servers(self):
        chrony = task('image_harden', 'Configure chrony sources on VMs')
        self.assertEqual(chrony['when'], "golden_target != 'proxmox-lxc'")
        block = chrony['block']
        remove = next(
            item for item in block
            if item['name'] == 'Remove the DHCP chrony source directory'
        )
        self.assertEqual(remove['ansible.builtin.lineinfile'], {
            'path': '/etc/chrony/chrony.conf',
            'regexp': '^sourcedir\\s+/run/chrony-dhcp\\s*$',
            'state': 'absent',
        })
        self.assertNotIn('when', remove)
        approved = next(
            item for item in block
            if item['name'] == 'Load only the approved chrony source directory'
        )
        self.assertEqual(approved['ansible.builtin.lineinfile'], {
            'path': '/etc/chrony/chrony.conf',
            'regexp': '^sourcedir\\s+/etc/chrony/sources\\.d\\s*$',
            'line': 'sourcedir /etc/chrony/sources.d',
        })

    def test_debian_vm_chrony_sources_exclude_the_packaged_pool(self):
        block = task('image_harden', 'Configure chrony sources on VMs')['block']
        remove = next(item for item in block if item['name'] == 'Remove the Debian chrony vendor pool')
        self.assertEqual(remove['when'], "golden_profile == 'debian-13'")
        self.assertEqual(remove['ansible.builtin.lineinfile'], {
            'path': '/etc/chrony/chrony.conf',
            'regexp': '^pool\\s+2\\.debian\\.pool\\.ntp\\.org\\s+iburst\\s*$',
            'state': 'absent',
        })

    def test_debian_vm_disables_multicast_name_resolution(self):
        block = task('image_harden', 'Configure chrony sources on VMs')['block']
        directory = next(
            item for item in block
            if item['name'] == 'Create the Debian resolved configuration directory'
        )
        self.assertEqual(directory['when'], "golden_profile == 'debian-13'")
        self.assertEqual(directory['ansible.builtin.file'], {
            'path': '/etc/systemd/resolved.conf.d',
            'state': 'directory',
            'owner': 'root',
            'group': 'root',
            'mode': '0755',
        })
        drop_in = next(
            item for item in block
            if item['name'] == 'Disable Debian multicast name resolution on VMs'
        )
        self.assertEqual(drop_in['when'], "golden_profile == 'debian-13'")
        self.assertEqual(drop_in['ansible.builtin.copy'], {
            'dest': '/etc/systemd/resolved.conf.d/60-zs-golden-images.conf',
            'owner': 'root',
            'group': 'root',
            'mode': '0644',
            'content': '[Resolve]\nLLMNR=no\nMulticastDNS=no\n',
        })

    def test_password_dictionary_is_installed_for_every_image(self):
        data = task('image_configure', 'Install shared image packages without starting services')['ansible.builtin.apt']
        env = jinja2.nativetypes.NativeEnvironment(undefined=jinja2.StrictUndefined)
        template = env.from_string(data['name'])
        policy = task('image_harden', 'Set the password dictionary and sequence policy')
        self.assertNotIn('when', policy)
        content = next(item for item in policy['block']
                       if item['name'] == 'Enable password dictionary and sequence checks')['ansible.builtin.copy']['content']
        self.assertIn('maxsequence = 3', content)
        self.assertIn('dictcheck = 1', content)
        quality = task('image_harden', 'Configure password quality for future local passwords')['ansible.builtin.copy']['content']
        for setting in ('minclass = 4', 'ucredit = -1', 'lcredit = -1', 'dcredit = -1', 'ocredit = -1'):
            self.assertIn(setting, quality)
        mode = task('image_configure', 'Ensure SSH configuration directory exists')['ansible.builtin.file']['mode']
        self.assertEqual(mode, '0700')
        for profile in ('debian-13', 'ubuntu-26.04'):
            for target in ('cloudstack-kvm', 'proxmox-kvm', 'proxmox-lxc'):
                rendered = template.render(golden_profile=profile, golden_target=target)
                for package in ('cracklib-runtime', 'wamerican'):
                    self.assertIn(package, rendered)

    def test_sudo_audit_policy_uses_the_supported_backend_for_each_profile(self):
        sudoers = task('image_harden', 'Configure audited sudo sessions while preserving provisioning access')
        content = sudoers['ansible.builtin.copy']['content']
        template = jinja2.Environment(
            undefined=jinja2.StrictUndefined,
            keep_trailing_newline=True,
        ).from_string(content)
        expected = {
            'debian-13': 'Defaults logfile="/var/log/sudo.log"',
            'ubuntu-26.04': None,
        }
        for profile, logfile in expected.items():
            rendered = template.render(golden_profile=profile)
            self.assertIn('Defaults use_pty', rendered)
            self.assertIn('Defaults timestamp_timeout=5', rendered)
            self.assertTrue(rendered.endswith('\n'))
            if logfile:
                self.assertIn(logfile, rendered)
            else:
                self.assertNotIn('Defaults logfile=', rendered)
        sudo_log = task('image_harden', 'Create the sudo audit log before the first privileged command')
        self.assertEqual(sudo_log['when'], "golden_profile == 'debian-13'")
        self.assertEqual(sudo_log['ansible.builtin.copy']['dest'], '/var/log/sudo.log')
        self.assertEqual(sudo_log['ansible.builtin.copy']['mode'], '0600')

    def test_runtime_vm_sysctl_checks_match_built_settings(self):
        settings = ROOT / 'ansible/roles/image_harden/files/sysctl-vm.conf'
        configured = {}
        for line in settings.read_text().splitlines():
            if line.strip() and not line.lstrip().startswith('#'):
                key, value = line.split('=', 1)
                configured[key.strip()] = value.strip()
        checks = task('runtime_checks', 'Read VM kernel settings')['loop']
        for check in checks:
            self.assertEqual(configured[check['key']], check['value'])

    def test_ssh_include_rewrite_is_stable_on_second_pass(self):
        data = task('image_harden', 'Place drop-in policies before every existing SSH setting')['ansible.builtin.copy']
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        env.filters['b64decode'] = lambda value: base64.b64decode(value).decode()
        env.filters['regex_replace'] = lambda value, pattern, replacement: re.sub(pattern, replacement, value)
        template = env.from_string(data['content'])
        def render(content):
            return template.render(golden_sshd_original={'content': base64.b64encode(content.encode()).decode()})
        original = 'PasswordAuthentication yes\nInclude /etc/ssh/sshd_config.d/*.conf\n'
        first = render(original)
        self.assertTrue(first.startswith('Include /etc/ssh/sshd_config.d/*.conf\n'))
        self.assertNotEqual(first, original)
        self.assertEqual(render(first), first)
        self.assertEqual(first.count('Include /etc/ssh/sshd_config.d/*.conf'), 1)

    def test_pam_missing_enforcement_changes_once_then_skips(self):
        item = task('image_harden', 'Enable password-quality and history profiles')
        self.assertEqual(item['changed_when'], "'changed' in golden_pam_update.stdout_lines")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / 'common-password'
            policy.write_text('password requisite pam_unix.so\n')
            calls = root / 'calls'
            updater = root / 'pam-auth-update'
            updater.write_text('#!/bin/sh\nprintf call >> "$CALLS"\n'
                               'printf "password requisite pam_pwquality.so\\npassword requisite pam_pwhistory.so remember=24 enforce_for_root use_authtok\\n" > "$POLICY"\n')
            updater.chmod(0o700)
            hasher = root / 'sha256sum'
            hasher.write_text('#!/usr/bin/env python3\nimport hashlib,sys\n'
                              'print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())\n')
            hasher.chmod(0o700)
            env = {**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH'],
                   'POLICY': str(policy), 'CALLS': str(calls), 'GOLDEN_PAM_REFRESH': 'false'}
            script = item['ansible.builtin.shell'].replace('/etc/pam.d/common-password', shlex.quote(str(policy)))
            first = subprocess.run(['/bin/sh', '-c', script], env=env, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout.strip(), 'changed')
            second = subprocess.run(['/bin/sh', '-c', script], env=env, capture_output=True, text=True)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(second.stdout, '')
            self.assertEqual(calls.read_text(), 'call')

    def test_faillock_skips_the_failure_line_after_a_good_password(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            'place_faillock', ROOT / 'ansible/roles/image_harden/files/place_faillock.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = (
            'auth\t[success=1 default=ignore]\tpam_unix.so nullok\n'
            'auth\trequisite\t\t\tpam_deny.so\n'
            'auth\trequired\t\t\tpam_permit.so\n')
        stacked = module.auth_stack(original)
        self.assertTrue(stacked.startswith('auth requisite pam_faillock.so preauth\n'))
        unix_at = stacked.index('pam_unix.so')
        fail_at = stacked.index('auth [default=die] pam_faillock.so authfail')
        success_at = stacked.index('auth sufficient pam_faillock.so authsucc')
        deny_at = stacked.index('pam_deny.so')
        self.assertLess(unix_at, fail_at)
        self.assertLess(fail_at, success_at)
        self.assertLess(success_at, deny_at)
        self.assertIn('success=1', stacked)
        self.assertEqual(module.auth_stack(stacked), stacked)
        account = module.account_stack('account\trequired\t\t\tpam_permit.so\n')
        self.assertTrue(account.startswith('account required pam_faillock.so\n'))

    def test_firewall_unit_waits_for_a_writable_root(self):
        block = task('image_harden', 'Apply the VM firewall on first boot')
        content = next(item for item in block['block']
                       if item['name'] == 'Install the firewall boot unit')['ansible.builtin.copy']['content']
        self.assertIn('DefaultDependencies=no', content)
        self.assertIn('After=systemd-remount-fs.service', content)
        self.assertNotIn('local-fs.target', content)
        self.assertIn('Before=network-pre.target ufw.service ssh.service', content)
        self.assertIn('WantedBy=network-pre.target', content)
        self.assertIn('ufw status | grep -q "22/tcp" || ufw allow 22/tcp', content)
        self.assertEqual(block['when'], "golden_target != 'proxmox-lxc'")

    def test_runtime_ssh_requires_root_login_disabled_after_lxc_cutover(self):
        asserts = task('runtime_checks', 'Require effective key-only administrative access')['ansible.builtin.assert']['that']
        self.assertIn("'permitrootlogin no' in golden_sshd.stdout_lines", asserts)
        self.assertIn("'maxsessions 4' in golden_sshd.stdout_lines", asserts)
        self.assertIn("'disableforwarding yes' in golden_sshd.stdout_lines", asserts)
        self.assertNotIn('prohibit-password', '\n'.join(asserts))

    def test_ssh_root_policy_is_target_specific(self):
        data = task('image_harden', 'Install the key-only SSH baseline')['ansible.builtin.copy']
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        for target, policy in [('cloudstack-kvm', 'no'), ('proxmox-lxc', 'prohibit-password')]:
            rendered = env.from_string(data['content']).render(
                golden_target=target, role_path=str(ROOT / 'ansible/roles/image_harden'),
                lookup=lambda plugin, path: Path(path).read_text())
            self.assertIn(f'PermitRootLogin {policy}\n', rendered)
            self.assertIn('PasswordAuthentication no\n', rendered)
            self.assertIn('PermitEmptyPasswords no\n', rendered)
            self.assertIn('DisableForwarding yes\n', rendered)
            self.assertIn('MaxSessions 4\n', rendered)
            self.assertNotIn('MaxSessions 10', rendered)

    def test_lxc_ssh_uses_service_activation_without_a_socket_owner(self):
        enable = task('image_configure', 'Enable services for the next guest boot only')
        service_loop = jinja2.nativetypes.NativeEnvironment(
            undefined=jinja2.StrictUndefined).from_string(enable['loop'])
        self.assertEqual(service_loop.render(golden_target='proxmox-lxc')[0], 'ssh.service')
        self.assertEqual(service_loop.render(golden_target='proxmox-kvm')[0], 'ssh')
        preset = task('image_configure', 'Keep SSH service activation through container first boot')
        self.assertEqual(preset['when'], "golden_target == 'proxmox-lxc'")
        self.assertEqual(
            preset['ansible.builtin.copy']['dest'],
            '/etc/systemd/system-preset/00-golden-images-ssh.preset',
        )
        self.assertEqual(
            preset['ansible.builtin.copy']['content'].splitlines(),
            ['enable ssh.service', 'disable ssh.socket'],
        )
        disable = task('image_configure', 'Disable SSH socket activation in container images')
        self.assertEqual(disable['ansible.builtin.command']['argv'],
                         ['systemctl', 'disable', '--no-reload', 'ssh.socket'])
        self.assertEqual(disable['when'], "golden_target == 'proxmox-lxc'")
        socket_state = task('runtime_checks', 'Read LXC SSH socket activation state')
        self.assertEqual(socket_state['ansible.builtin.command']['argv'],
                         ['systemctl', 'show', '--property=ActiveState', '--value', 'ssh.socket'])
        socket_enablement = task('runtime_checks', 'Read LXC SSH socket enablement')
        self.assertEqual(socket_enablement['ansible.builtin.command']['argv'],
                         ['systemctl', 'is-enabled', 'ssh.socket'])
        sole_owner = task('runtime_checks', 'Require the SSH service as the sole LXC activation owner')
        self.assertIn("golden_lxc_ssh_socket_state.stdout == 'inactive'", sole_owner['ansible.builtin.assert']['that'])
        self.assertIn("golden_lxc_ssh_socket_enabled.stdout == 'disabled'", sole_owner['ansible.builtin.assert']['that'])

    def test_lxc_restores_crontab_mode_before_cron_starts(self):
        hardening = task('image_harden', 'Restore the system crontab mode before cron starts on LXC')
        self.assertEqual(hardening['when'], "golden_target == 'proxmox-lxc'")
        drop_in = hardening['block'][1]['ansible.builtin.copy']
        self.assertEqual(
            drop_in['dest'],
            '/etc/systemd/system/cron.service.d/60-golden-image-crontab.conf',
        )
        self.assertEqual(
            drop_in['content'].splitlines(),
            ['[Service]', 'ExecStartPre=/usr/bin/chmod 0600 /etc/crontab'],
        )
        runtime = task('runtime_checks', 'Validate the LXC system crontab after guest boot')
        self.assertEqual(runtime['when'], hardening['when'])
        self.assertEqual(runtime['block'][0]['ansible.builtin.stat']['path'], '/etc/crontab')
        checks = runtime['block'][1]['ansible.builtin.assert']['that']
        self.assertIn("golden_lxc_crontab.stat.mode == '0600'", checks)
        self.assertIn("ansible_facts.services['cron.service'].state == 'running'", checks)

    def test_sshd_config_matches_the_drop_in_limits(self):
        loop = task('image_harden', 'Write the SSH settings the benchmark reads from sshd_config')['loop']
        values = {item['key']: item['value'] for item in loop}
        self.assertEqual(values['DisableForwarding'], 'yes')
        self.assertEqual(values['MaxSessions'], '4')
        self.assertNotIn('10', values['MaxSessions'])

    def test_vm_kernel_settings_are_reapplied_after_the_network(self):
        block = task('image_harden', 'Reapply VM kernel settings after interfaces exist')
        content = next(item for item in block['block']
                       if item['name'] == 'Install the late kernel-settings unit')['ansible.builtin.copy']['content']
        self.assertIn('After=network-online.target', content)
        self.assertNotIn('Before=ssh.service', content)
        self.assertNotIn('network-pre.target', content)
        self.assertNotIn('cloud-init.service', content)
        self.assertEqual(task('runtime_checks', 'Apply the late VM kernel settings before reading them')['when'],
                         "golden_target != 'proxmox-lxc'")
        self.assertIn('/etc/sysctl.d/60-zs-golden-images.conf', content)
        self.assertEqual(block['when'], "golden_target != 'proxmox-lxc'")

    def test_shared_memory_is_remounted_without_an_api_mount_unit(self):
        block = task('image_harden', 'Mount temporary filesystems without execution on VMs')
        names = [item['name'] for item in block['block']]
        self.assertIn('Do not replace the shared-memory API mount', names)
        content = next(item for item in block['block']
                       if item['name'] == 'Install the shared-memory remount')['ansible.builtin.copy']['content']
        self.assertIn('DefaultDependencies=no', content)
        self.assertIn('remount,nosuid,nodev,noexec,mode=1777 /dev/shm', content)
        self.assertNotIn('dev-shm.mount', content)
        hook = (ROOT / 'builders/diskimage-builder/elements/zs-configure/finalise.d/99-zs-fstab').read_text()
        self.assertIn('tmpfs %s tmpfs nosuid,nodev,noexec 0 0', hook)
        self.assertIn('/dev/shm', hook)

    def test_shared_guest_controls_match_both_benchmarks(self):
        self.assertIn('fs.suid_dumpable=0\n', (ROOT / 'ansible/roles/image_harden/files/sysctl-vm.conf').read_text())
        coredump = task('image_harden', 'Set the core dump process size')['ansible.builtin.copy']['content']
        self.assertIn('Storage=none', coredump)
        self.assertIn('ProcessSizeMax=0', coredump)
        apt = task('image_harden', 'Refuse insecure apt repositories')['ansible.builtin.copy']['content']
        self.assertIn('Acquire::AllowInsecureRepositories "0";', apt)
        self.assertIn('Acquire::AllowWeakRepositories "0";', apt)
        self.assertIn('Acquire::AllowDowngradeToInsecureRepositories "0";', apt)
        self.assertIn('Acquire::Check-Date "true";', apt)
        modules = task('image_harden', 'Disable unused filesystem modules in the file the Ubuntu benchmark reads')
        self.assertEqual(modules['when'], "golden_target != 'proxmox-lxc'")
        self.assertIn(
            "install cramfs /bin/false", modules["ansible.builtin.copy"]["content"]
        )
        self.assertNotIn("install iso9660", modules["ansible.builtin.copy"]["content"])
        self.assertNotIn("install vfat", modules["ansible.builtin.copy"]["content"])
        vm_modules = task(
            "image_harden", "Disable unneeded filesystem modules in VM guests only"
        )
        self.assertIn(
            "install usb-storage /bin/false",
            vm_modules["ansible.builtin.copy"]["content"],
        )
        self.assertIn(
            "install udf /bin/false", vm_modules["ansible.builtin.copy"]["content"]
        )
        self.assertNotIn(
            "install iso9660", vm_modules["ansible.builtin.copy"]["content"]
        )
        self.assertNotIn("install vfat", vm_modules["ansible.builtin.copy"]["content"])
        for module in ("dccp", "sctp", "rds", "tipc"):
            self.assertIn(
                f"install {module} /bin/false",
                vm_modules["ansible.builtin.copy"]["content"],
            )
        names = [item["name"] for item in tasks("image_harden")]
        self.assertNotIn('Enable AppArmor on the VM kernel command line', names)
        hook = ROOT / 'builders/diskimage-builder/elements/zs-configure/finalise.d/99-zs-grub'
        with tempfile.TemporaryDirectory() as directory:
            defaults = Path(directory) / 'default'
            defaults.write_text('GRUB_CMDLINE_LINUX_DEFAULT="quiet"\nGRUB_CMDLINE_LINUX=""\n')
            env = {**os.environ, 'ZS_GRUB_SKIP_MKCONFIG': '1'}
            result = subprocess.run(['bash', str(hook), str(defaults), str(Path(directory) / 'grub.cfg')],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            text = defaults.read_text()
            self.assertIn('GRUB_CMDLINE_LINUX_DEFAULT="quiet apparmor=1 security=apparmor"', text)
            dropin = Path(directory) / 'grub.d' / 'zz-zs-apparmor.cfg'
            self.assertEqual(dropin.read_text(),
                             'GRUB_CMDLINE_LINUX_DEFAULT="${GRUB_CMDLINE_LINUX_DEFAULT} apparmor=1 security=apparmor"\n')
            again = subprocess.run(['bash', str(hook), str(defaults), str(Path(directory) / 'grub.cfg')],
                                   env=env, capture_output=True, text=True)
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertEqual(defaults.read_text(), text)

    def test_dynamic_motd_lines_are_commented(self):
        self.assertEqual(task('image_harden', 'Comment dynamic MOTD lines that identify the guest OS')['ansible.builtin.script'],
                         'comment_motd.py')
        with tempfile.TemporaryDirectory() as directory:
            sshd = Path(directory) / 'sshd'
            sshd.write_text('session    optional     pam_motd.so motd=/run/motd.dynamic\n'
                            'session    optional     pam_motd.so noupdate\n')
            env = {**os.environ, 'GOLDEN_PAM_DIR': directory}
            script = ROOT / 'ansible/roles/image_harden/files/comment_motd.py'
            first = subprocess.run([sys.executable, str(script)], env=env, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout.strip(), 'changed')
            text = sshd.read_text()
            self.assertIn('# session    optional     pam_motd.so motd=/run/motd.dynamic', text)
            self.assertIn('# session    optional     pam_motd.so noupdate', text)
            self.assertNotRegex(text, r'(?m)^session\s+optional\s+pam_motd\.so')
            second = subprocess.run([sys.executable, str(script)], env=env, capture_output=True, text=True)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(second.stdout, '')

    def test_provenance_never_embeds_private_mirror(self):
        data = task('image_configure', 'Record source manifest provenance')['ansible.builtin.copy']
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        env.filters['to_nice_json'] = json.dumps
        result = json.loads(env.from_string(data['content']).render(
            golden_profile='debian-13', golden_target='cloudstack-kvm', golden_image_version='20261115',
            golden_source_kind='apt-snapshot', golden_source_commit='a'*40,
            golden_source_image_sha256='b'*64, golden_source_image_url='https://private.invalid/snapshot'))
        self.assertEqual(result['source_manifest_sha256'], 'b'*64)
        self.assertEqual(result['acceptance_source'], 'signed-release-metadata')
        self.assertNotIn('status', result)
        self.assertNotIn('source_image_url', result)
        self.assertNotIn('source_image_sha256', result)

    def test_build_hardening_record_has_exact_guest_scope(self):
        data = task("image_harden", "Record build-time hardening")[
            "ansible.builtin.copy"
        ]
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["to_nice_json"] = json.dumps
        template = environment.from_string(data["content"])
        guest_settings = {
            "account-file-permissions",
            "account-lockout",
            "core-dump-limit",
            "coredump-storage",
            "cron-access",
            "default-umask",
            "inactive-account-expiry",
            "journal-limits",
            "login-banners",
            "password-aging-defaults",
            "password-history",
            "password-quality",
            "persistent-journal",
            "root-password-lock",
            "session-timeout",
            "ssh-key-only",
            "sudo-session-logging",
        }
        vm_settings = {
            "apparmor",
            "chrony-sources",
            "filesystem-mounts",
            "firewall",
            "module-denylist",
            "vm-sysctl-baseline",
        }
        for target in ("cloudstack-kvm", "proxmox-kvm", "proxmox-lxc"):
            with self.subTest(target=target):
                report = json.loads(template.render(golden_target=target))
                self.assertEqual(report["baseline"], "zsoftly-hardened")
                self.assertEqual(report["baseline_version"], "v1")
                self.assertEqual(report["coverage"], "build-time-only")
                self.assertNotIn("cis_complete", report)
                self.assertNotIn("promotion_allowed", report)
                self.assertEqual(report["acceptance_source"], "signed-release-metadata")
                self.assertCountEqual(
                    report["manual_controls"],
                    ["ZS-GI-JOURNAL-001", "ZS-GI-SERVICES-001"],
                )
                self.assertCountEqual(
                    report["unimplemented"], ["auditd-rules", "bootloader-policy"]
                )
                if target == "proxmox-lxc":
                    self.assertCountEqual(report["configured"], guest_settings)
                    self.assertCountEqual(
                        report["host_owned"],
                        [
                            "apparmor",
                            "bootloader",
                            "disk-partitioning",
                            "filesystem-mounts",
                            "firewall",
                            "kernel-modules",
                            "sysctl",
                            "time-synchronization",
                        ],
                    )
                    self.assertIn(
                        "root-key-only-until-instance-admin-provisioned",
                        report["provisioning_exceptions"],
                    )
                else:
                    self.assertCountEqual(
                        report["configured"], guest_settings | vm_settings
                    )
                    self.assertEqual(report["host_owned"], [])
                    self.assertEqual(report["provisioning_exceptions"], [])

    def test_runtime_apt_sources_are_public_and_signed(self):
        data = task('image_cleanup', 'Configure signed public update repositories')['ansible.builtin.copy']
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        for profile, suite in [('debian-13', 'trixie'), ('ubuntu-26.04', 'resolute')]:
            result = env.from_string(data['content']).render(golden_profile=profile)
            self.assertIn(suite+'-security', result)
            self.assertEqual(result.count('Signed-By:'), 2)
            self.assertNotIn('trusted=yes', result)
            self.assertNotIn('Check-Valid-Until: no', result)
            self.assertNotIn('http://', result)

    def test_vm_dns_and_metadata_have_one_runtime_owner(self):
        data = task('image_configure', 'Configure the platform cloud-init datasource')['ansible.builtin.copy']
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        for target, platform, datasources in (
                ('cloudstack-kvm', 'cloudstack', ['CloudStack', 'ConfigDrive', 'None']),
                ('proxmox-kvm', 'proxmox', ['NoCloud', 'None'])):
            config = yaml.safe_load(env.from_string(data['content']).render(golden_target=target))
            self.assertEqual(config['datasource_list'], datasources)
            self.assertEqual(config['apt'], {'preserve_sources_list': True})
            self.assertEqual(config['system_info']['network'], {'renderers': ['netplan'], 'activators': ['netplan']})
            self.assertTrue(env.from_string(data['dest']).render(golden_target=target).endswith(f'90-zs-{platform}.cfg'))
        deps = (ROOT / 'builders/diskimage-builder/elements/zs-configure/element-deps').read_text().splitlines()
        self.assertIn('cloud-init', deps)
        self.assertNotIn('cloud-init-datasources', deps)
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        package_template = task('image_configure', 'Install shared image packages without starting services')['ansible.builtin.apt']['name']
        service_template = task('image_configure', 'Enable services for the next guest boot only')['loop']
        for target in ('cloudstack-kvm', 'proxmox-kvm', 'proxmox-lxc'):
            packages = yaml.safe_load(env.from_string(package_template).render(
                golden_target=target, golden_profile='debian-13'))
            services = yaml.safe_load(env.from_string(service_template).render(golden_target=target))
            for package in ('netplan.io', 'systemd-resolved', 'ufw', 'apparmor', 'apparmor-utils'):
                self.assertEqual(package in packages, target != 'proxmox-lxc')
            for package in ('aide', 'aide-common', 'cron', 'libsss-sudo'):
                self.assertIn(package, packages)
            for service in ('systemd-networkd', 'systemd-resolved', 'apparmor'):
                self.assertEqual(service in services, target != 'proxmox-lxc')
            self.assertIn('cron', services)
            self.assertNotIn('ifupdown', packages)

    def test_debian_container_applies_proxmox_interface_configuration(self):
        install = task('image_configure', 'Install the Debian container network applicator')
        enable = task('image_configure', 'Enable Debian container network configuration on first boot')
        self.assertEqual(install['ansible.builtin.apt']['name'], 'ifupdown')
        self.assertFalse(install['ansible.builtin.apt']['install_recommends'])
        self.assertEqual(install['when'], "golden_target == 'proxmox-lxc' and golden_profile == 'debian-13'")
        self.assertEqual(enable['ansible.builtin.command']['argv'],
                         ['systemctl', 'enable', '--no-reload', 'networking.service'])
        self.assertEqual(enable['when'], install['when'])

    def test_debian_vms_install_the_pyjwt_security_backport(self):
        stage = task('image_configure', 'Stage the Debian PyJWT security backport')
        install = task('image_configure', 'Install the Debian PyJWT security backport')
        remove = task('image_configure', 'Remove the staged Debian PyJWT package')
        condition = "golden_profile == 'debian-13' and golden_target != 'proxmox-lxc'"
        self.assertEqual(stage['when'], condition)
        self.assertEqual(install['when'], condition)
        self.assertEqual(remove['when'], condition)
        self.assertEqual(stage['ansible.builtin.copy']['dest'], '/var/tmp/python3-jwt-backport.deb')
        self.assertEqual(install['ansible.builtin.apt']['deb'], '/var/tmp/python3-jwt-backport.deb')
        package = ROOT / 'ansible/roles/image_configure/files' / stage['ansible.builtin.copy']['src']
        self.assertEqual(hashlib.sha256(package.read_bytes()).hexdigest(),
                         'f153c05ebd6bed868e3e95121a0419b9ac91f4cbe222085b030c947d5c41bd91')

    def test_build_dns_is_preserved_privately_around_package_installation(self):
        names = [item['name'] for item in tasks('image_configure')]
        preserve = task('image_configure', 'Preserve build DNS before installing the runtime resolver')
        restore = task('image_configure', 'Restore build DNS until final image cleanup')
        self.assertTrue(preserve['no_log'])
        self.assertTrue(restore['no_log'])
        self.assertFalse(restore['ansible.builtin.copy']['follow'])
        self.assertEqual(preserve['when'], "golden_target != 'proxmox-lxc'")
        self.assertEqual(restore['when'], preserve['when'])
        install = names.index('Install shared image packages without starting services')
        self.assertLess(names.index(preserve['name']), install)
        self.assertGreater(names.index(restore['name']), install)

    def test_cleanup_removes_private_resolvers_without_following_symlinks(self):
        item = task('image_cleanup', 'Remove inherited resolver configuration after package operations')
        self.assertEqual(tasks('image_cleanup')[-1]['name'], item['name'])
        for target in ('cloudstack-kvm', 'proxmox-kvm', 'proxmox-lxc'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                etc = root / 'etc'
                etc.mkdir()
                run = root / 'run'
                (run / 'systemd' / 'resolve').mkdir(parents=True)
                private = root / 'private-resolver'
                private.write_text('nameserver 192.0.2.1\nsearch private.invalid\n')
                (etc / 'resolv.conf').symlink_to(private)
                (etc / 'resolv.conf.ORIG').write_text(private.read_text())
                if target != 'proxmox-lxc':
                    (etc / '.resolv.conf.systemd-resolved.bak').write_text(private.read_text())
                    (run / 'systemd' / 'resolve' / 'stub-resolv.conf').write_text(private.read_text())
                mountpoint = root / 'mountpoint'
                mountpoint.write_text('#!/bin/sh\nexit 1\n')
                mountpoint.chmod(0o700)
                script = item['ansible.builtin.shell'].replace('/etc', shlex.quote(str(etc))).replace(' /run', ' ' + shlex.quote(str(run)))
                result = subprocess.run(['/bin/sh', '-c', script], text=True, capture_output=True,
                                        env={**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH'],
                                             'GOLDEN_TARGET': target})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(private.read_text(), 'nameserver 192.0.2.1\nsearch private.invalid\n')
                self.assertFalse((etc / 'resolv.conf.ORIG').exists())
                if target != 'proxmox-lxc':
                    self.assertEqual(os.readlink(etc / 'resolv.conf'), '../run/systemd/resolve/stub-resolv.conf')
                    self.assertFalse((etc / '.resolv.conf.systemd-resolved.bak').exists())
                    self.assertFalse((run / 'systemd' / 'resolve' / 'stub-resolv.conf').exists())
                else:
                    self.assertFalse((etc / 'resolv.conf').is_symlink())
                    self.assertEqual((etc / 'resolv.conf').read_bytes(), b'')

    def test_build_dns_restore_replaces_symlink_without_modifying_its_target(self):
        restore = task('image_configure', 'Restore build DNS until final image cleanup')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'stub-resolv.conf'
            target.write_text('nameserver 127.0.0.53\n')
            resolver = root / 'resolv.conf'
            resolver.symlink_to(target)
            arguments = dict(restore['ansible.builtin.copy'])
            arguments.pop('owner')
            arguments.pop('group')
            arguments['dest'] = str(resolver)
            arguments['content'] = 'nameserver 192.0.2.1\n'
            minimal = [{'hosts': 'localhost', 'connection': 'local', 'gather_facts': False,
                        'tasks': [{'ansible.builtin.copy': arguments, 'no_log': True}]}]
            path = root / 'play.yml'
            path.write_text(yaml.safe_dump(minimal))
            result = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(path)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(resolver.is_symlink())
            self.assertEqual(resolver.read_text(), 'nameserver 192.0.2.1\n')
            self.assertEqual(target.read_text(), 'nameserver 127.0.0.53\n')

    def test_vm_resolver_cleanup_guards_parents_and_mounts_without_following_leaf_links(self):
        item = task('image_cleanup', 'Remove inherited resolver configuration after package operations')
        cases = ('leaf-links', 'linked-etc', 'linked-run', 'linked-systemd', 'linked-resolve',
                 'mounted-etc', 'mounted-run', 'mounted-systemd', 'mounted-resolve', 'mounted-stub', 'mounted-backup')
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                etc = root / 'etc'
                etc.mkdir()
                run = root / 'run'
                resolve = run / 'systemd' / 'resolve'
                resolve.mkdir(parents=True)
                private = root / 'private'
                private.mkdir()
                secret = private / 'stub-resolv.conf'
                secret.write_text('nameserver 192.0.2.1\nsearch private.invalid\n')
                resolver = etc / 'resolv.conf'
                resolver.write_text(secret.read_text())
                backup = etc / '.resolv.conf.systemd-resolved.bak'
                stub = resolve / 'stub-resolv.conf'
                if case == 'leaf-links':
                    backup.symlink_to(secret)
                    stub.symlink_to(secret)
                elif case.startswith('linked-'):
                    parent = {'etc': etc, 'run': run, 'systemd': run / 'systemd', 'resolve': resolve}[case[7:]]
                    parent.rename(root / 'original-parent')
                    parent.symlink_to(private)
                else:
                    backup.write_text(secret.read_text())
                    stub.write_text(secret.read_text())
                mounted = {'etc': etc, 'run': run, 'systemd': run / 'systemd', 'resolve': resolve,
                           'stub': stub, 'backup': backup}.get(case[8:]) if case.startswith('mounted-') else None
                mountpoint = root / 'mountpoint'
                mountpoint.write_text('#!/bin/sh\n' + ('test "$2" = ' + shlex.quote(str(mounted)) + '\n' if mounted else 'exit 1\n'))
                mountpoint.chmod(0o700)
                script = item['ansible.builtin.shell'].replace('/etc', shlex.quote(str(etc))).replace(' /run', ' ' + shlex.quote(str(run)))
                result = subprocess.run(['/bin/sh', '-c', script], capture_output=True, text=True,
                                        env={**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH'],
                                             'GOLDEN_TARGET': 'cloudstack-kvm'})
                self.assertEqual(result.returncode == 0, case == 'leaf-links', result.stderr)
                self.assertEqual(secret.read_text(), 'nameserver 192.0.2.1\nsearch private.invalid\n')
                if case == 'leaf-links':
                    self.assertFalse(backup.is_symlink())
                    self.assertFalse(stub.is_symlink())
                elif case != 'linked-etc':
                    self.assertEqual(resolver.read_text(), secret.read_text())

    def test_cleanup_refuses_a_mounted_resolver_before_removing_it(self):
        item = task('image_cleanup', 'Remove inherited resolver configuration after package operations')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            resolver = root / 'resolv.conf'
            resolver.write_text('nameserver 192.0.2.1\n')
            mountpoint = root / 'mountpoint'
            mountpoint.write_text('#!/bin/sh\nexit 0\n')
            mountpoint.chmod(0o700)
            script = item['ansible.builtin.shell'].replace('/etc/resolv.conf', shlex.quote(str(resolver)))
            result = subprocess.run(['/bin/sh', '-c', script], capture_output=True, text=True,
                                    env={**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH'],
                                         'GOLDEN_TARGET': 'cloudstack-kvm'})
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(resolver.read_text(), 'nameserver 192.0.2.1\n')

    def test_post_ansible_cleanup_removes_residue_and_preserves_temporary_roots(self):
        source = (ROOT / 'scripts/configure-rootfs.sh').read_text()
        self.assertLess(source.index('/opt/zs-golden-images/venv/bin/ansible-playbook'),
                        source.index("<<'CLEAN_ANSIBLE'"))
        body = source.split("<<'CLEAN_ANSIBLE'\n", 1)[1].split('\nCLEAN_ANSIBLE', 1)[0]
        for fault in (None, 'linked-root', 'linked-var', 'linked-tmp', 'linked-var/tmp', 'linked-root/.ansible',
                      'mounted-tmp', 'mounted-var/tmp', 'mounted-root/.ansible'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name in ('tmp', 'var/tmp', 'root/.ansible/tmp'):
                    (root / name).mkdir(parents=True)
                    (root / name / 'payload').write_text('temporary')
                for name in ('tmp', 'var/tmp'):
                    (root / name).chmod(0o1777)
                external = root / 'private'
                external.mkdir()
                (external / 'keep').write_text('unchanged')
                (root / 'tmp/outside').symlink_to(external)
                if fault and fault.startswith('linked-'):
                    path = root / fault.removeprefix('linked-')
                    path.rename(root / 'original-parent')
                    path.symlink_to(external)
                mounted = root / fault.removeprefix('mounted-') if fault and fault.startswith('mounted-') else None
                mountpoint = root / 'mountpoint'
                mountpoint.write_text('#!/bin/sh\n' + ('test "$2" = ' + shlex.quote(str(mounted)) + '\n' if mounted else 'exit 1\n'))
                mountpoint.chmod(0o700)
                # Translate each guest root once; never rewrite a temporary fixture path twice.
                script = re.sub(r'(?<![A-Za-z0-9_/.-])/(root|var|tmp)(?=[/\s;])',
                                lambda match: shlex.quote(str(root / match.group(1))), body)
                result = subprocess.run(['/bin/sh', '-c', script], capture_output=True, text=True,
                                        env={**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH']})
                self.assertEqual(result.returncode == 0, fault is None, result.stderr)
                self.assertEqual((external / 'keep').read_text(), 'unchanged')
                if fault is None:
                    self.assertFalse((root / 'root/.ansible').exists())
                    for name in ('tmp', 'var/tmp'):
                        self.assertEqual(list((root / name).iterdir()), [])
                        self.assertEqual((root / name).stat().st_mode & 0o7777, 0o1777)
                else:
                    # All guards run before any deletion, including faults on a later path.
                    preserved = root / ('original-parent/payload' if fault == 'linked-tmp' else 'tmp/payload')
                    self.assertTrue(preserved.exists())

    def test_role_keeps_live_module_payload_until_post_ansible_cleanup(self):
        role = task('image_cleanup', 'Remove captured identities and private runtime data')['ansible.builtin.shell']
        source = (ROOT / 'scripts/configure-rootfs.sh').read_text()
        post = source.split("<<'CLEAN_ANSIBLE'\n", 1)[1].split('\nCLEAN_ANSIBLE', 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('tmp', 'var/tmp', 'var/log', 'root/.ansible/tmp', 'etc/ssh', 'var/lib/systemd', 'home'):
                (root / name).mkdir(parents=True)
            payload = root / 'tmp/ansible_ansible.legacy.command_payload.zip'
            payload.write_bytes(b'live module payload')
            (root / 'var/tmp/leftover').write_text('temporary')
            (root / 'root/.ansible/tmp/module').write_text('temporary')
            (root / 'var/log/build.log').write_text('private log')
            mountpoint = root / 'mountpoint'
            mountpoint.write_text('#!/bin/sh\nexit 1\n')
            mountpoint.chmod(0o700)
            def translate(script):
                return re.sub(r'(?<![A-Za-z0-9_/.-])/(etc|var|root|home|tmp)(?=[/\s;])',
                              lambda match: shlex.quote(str(root / match.group(1))), script)
            environment = {**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH']}
            # The child reads its still-live payload after the actual role shell finishes.
            command = translate(role) + '\ntest -s ' + shlex.quote(str(payload)) + '\n'
            result = subprocess.run(['/bin/sh', '-ec', command], env=environment, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(payload.read_bytes(), b'live module payload')
            self.assertEqual(list((root / 'var/log').iterdir()), [])
            subprocess.run(['/bin/sh', '-ec', translate(post)], env=environment, capture_output=True, text=True, check=True)
            self.assertFalse(payload.exists())
            self.assertEqual(list((root / 'var/tmp').iterdir()), [])
            self.assertFalse((root / 'root/.ansible').exists())

    def test_audit_accepts_external_acceptance_provenance_without_accepting_lxc(self):
        source = (ROOT / 'scripts/audit-guest.sh').read_text()
        expression = source.split("jq -e --arg p \"$profile\" '", 1)[1].split("' /etc/golden-image.json", 1)[0]
        provenance = {'profile': 'debian-13', 'source_commit': 'a' * 40, 'source_kind': 'apt-snapshot',
                      'source_manifest_sha256': 'b' * 64, 'target': 'cloudstack-kvm',
                      'acceptance_source': 'signed-release-metadata'}
        for update, accepted in [({}, True), ({'target': 'proxmox-lxc'}, False),
                                 ({'acceptance_source': 'self-approved'}, False),
                                 ({'source_commit': 'invalid'}, False)]:
            with self.subTest(update=update):
                result = subprocess.run(['jq', '-e', '--arg', 'p', 'debian-13', expression],
                                        input=json.dumps({**provenance, **update}), text=True, capture_output=True)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_remediation_control_choices_set_real_ansible_facts(self):
        play = yaml.safe_load((ROOT / 'ansible/playbooks/50-remediate-vm.yml').read_text())[0]
        setting = next(item for item in play['pre_tasks'] if item['name'] == 'Apply reviewed per-control selections')
        minimal = [{'hosts': 'localhost', 'connection': 'local', 'gather_facts': False,
                    'vars': {'golden_cis_rule_settings': {'deb13cis_rule_5_2_4': False,
                                                        'deb13cis_rule_1_1_1_1': True}},
                    'tasks': [setting, {'ansible.builtin.assert': {'that': [
                        'not deb13cis_rule_5_2_4', 'deb13cis_rule_1_1_1_1']}}]}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'play.yml'
            path.write_text(yaml.safe_dump(minimal))
            result = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(path)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_adapter_rejects_invalid_phase_before_execution(self):
        result = subprocess.run([str(ROOT / 'scripts/configure-rootfs.sh'), 'oops', 'debian-13',
                                 'cloudstack-kvm', '/tmp/root', '/tmp/meta'], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Unsupported phase', result.stderr)

    def test_adapter_requires_explicit_live_authorization(self):
        env = os.environ.copy()
        env.pop('GOLDEN_APPLY', None)
        result = subprocess.run([str(ROOT / 'scripts/configure-rootfs.sh'), 'configure', 'debian-13',
                                 'cloudstack-kvm', '/tmp/root', '/tmp/meta'], env=env,
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('explicitly authorized', result.stderr)

    def test_chroot_adapter_uses_installed_ansible_collection(self):
        source = (ROOT / 'scripts/configure-rootfs.sh').read_text()
        self.assertIn('ANSIBLE_COLLECTIONS_PATH=/opt/zs-golden-images/collections', source)
        self.assertIn('/opt/zs-golden-images/venv/bin/ansible-playbook', source)

    def test_managed_readiness_binds_the_local_identity(self):
        block = task('runtime_checks', 'Verify managed Wazuh readiness')['block']
        names = [item['name'] for item in block]
        bind = next(t for t in block if t['name'] == 'Bind manager verification to this guest identity')
        self.assertEqual(bind['ansible.builtin.assert']['that'],
                         'golden_wazuh_local_identity.stdout == golden_wazuh_agent_id')
        self.assertTrue(bind['no_log'])
        self.assertLess(names.index('Bind manager verification to this guest identity'),
                        names.index('Read manager-confirmed agent status'))

    def test_python_install_uses_hashed_lock_without_dynamic_dependencies(self):
        install = task('builder', 'Install exact hashed Python dependencies')['ansible.builtin.pip']
        self.assertEqual(install['extra_args'], '--require-hashes --only-binary=:all:')
        dib = task('builder', 'Install diskimage-builder without resolving or rebuilding dependencies')['ansible.builtin.pip']
        self.assertEqual(dib['extra_args'], '--no-deps --no-build-isolation')
        lock = (ROOT / 'ansible/requirements-builder.lock').read_text()
        self.assertIn('ansible-core==2.20.4', lock)
        self.assertIn('pbr==7.1.3', lock)
        self.assertIn('--hash=sha256:', lock)

    def test_candidate_carries_verified_toolchain_inventory(self):
        pipeline = (ROOT / 'scripts/pipeline.sh').read_text()
        toolchain = (ROOT / 'scripts/verify-toolchain.py').read_text()
        self.assertIn('python3 "$repo/scripts/verify-toolchain.py"', pipeline)
        self.assertIn("installed.get('python_lock_sha256')", toolchain)
        self.assertIn("installed.get('python_inventory_sha256')", toolchain)
        self.assertIn('toolchain:$toolchain[0]', pipeline)

    def test_cloud_init_runtime_wait_has_deadline(self):
        runtime = task('runtime_checks', 'Require completed cloud-init on VMs')
        command = runtime['block'][0]
        self.assertEqual(command['timeout'], 180)
        self.assertEqual(
            command['ansible.builtin.command']['argv'],
            ['cloud-init', 'status', '--wait', '--format', 'json'],
        )
        self.assertFalse(command['failed_when'])

    def test_cloud_init_runtime_rejects_unrecognized_degraded_reports(self):
        runtime = task('runtime_checks', 'Require completed cloud-init on VMs')
        deprecation = (
            "'user' of type string is deprecated in 22.2 and scheduled to be removed in "
            "27.2. Use 'users' list instead."
        )
        clean = {'status': 'done', 'errors': [], 'recoverable_errors': {}}
        degraded = {
            'status': 'done',
            'extended_status': 'degraded done',
            'datasource': 'NoCloud',
            'detail': 'DataSourceNoCloud [seed=/dev/sr0]',
            'errors': [],
            'recoverable_errors': {'DEPRECATED': [deprecation, deprecation]},
            'init-local': {'errors': [], 'recoverable_errors': {}},
            'init': {'errors': [], 'recoverable_errors': {'DEPRECATED': [deprecation]}},
            'modules-config': {
                'errors': [],
                'recoverable_errors': {'DEPRECATED': [deprecation]},
            },
            'modules-final': {'errors': [], 'recoverable_errors': {}},
        }

        def run_report(target, returncode, report):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                binary = root / 'cloud-init'
                binary.write_text(
                    '#!/bin/sh\nprintf \'%s\\n\' "$CLOUD_INIT_REPORT"\nexit "$CLOUD_INIT_RC"\n'
                )
                binary.chmod(0o700)
                play = [
                    {
                        'hosts': 'localhost',
                        'connection': 'local',
                        'gather_facts': False,
                        'vars': {'golden_target': target},
                        'environment': {
                            'PATH': directory + os.pathsep + os.environ['PATH'],
                            'CLOUD_INIT_REPORT': report
                            if isinstance(report, str)
                            else json.dumps(report),
                            'CLOUD_INIT_RC': str(returncode),
                        },
                        'tasks': [runtime],
                    }
                ]
                path = root / 'play.yml'
                path.write_text(yaml.safe_dump(play, sort_keys=False))
                return subprocess.run(
                    ['ansible-playbook', '-i', 'localhost,', str(path)],
                    capture_output=True,
                    text=True,
                )

        for target, returncode, report in (
            ('proxmox-kvm', 0, clean),
            ('cloudstack-kvm', 0, clean),
            ('proxmox-kvm', 2, degraded),
        ):
            with self.subTest(target=target, returncode=returncode, report=report):
                result = run_report(target, returncode, report)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        rejected = (
            ('proxmox-kvm', 1, clean),
            ('proxmox-kvm', 0, {**clean, 'errors': ['failure']}),
            (
                'proxmox-kvm',
                2,
                {**degraded, 'recoverable_errors': {'DEPRECATED': ['unknown']}},
            ),
            ('cloudstack-kvm', 2, degraded),
            (
                'proxmox-kvm',
                2,
                {**degraded, 'detail': 'DataSourceNoCloud [seed=/dev/sr1]'},
            ),
            ('proxmox-kvm', 0, {**clean, 'status': 'running'}),
            (
                'proxmox-kvm',
                2,
                {
                    **degraded,
                    'init-local': {
                        'errors': [],
                        'recoverable_errors': {'DEPRECATED': [deprecation]},
                    },
                },
            ),
            (
                'proxmox-kvm',
                2,
                {
                    **degraded,
                    'modules-final': {'errors': ['failure'], 'recoverable_errors': {}},
                },
            ),
            ('proxmox-kvm', 0, 'not json'),
        )
        for target, returncode, report in rejected:
            with self.subTest(target=target, returncode=returncode, report=report):
                result = run_report(target, returncode, report)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_native_builder_uses_upstream_build_tags(self):
        build = task('builder', 'Build the pinned native executable')
        self.assertEqual(build['environment']['GOFLAGS'],
                         '-tags=containers_image_storage_stub,containers_image_docker_daemon_stub,containers_image_openpgp')

    def test_vm_remediation_requires_server_level_one_tags(self):
        play = yaml.safe_load((ROOT / 'ansible/playbooks/50-remediate-vm.yml').read_text())[0]
        guards = play['pre_tasks'][0]['ansible.builtin.assert']['that']
        self.assertIn("ansible_run_tags == ['level1-server']", guards)
        self.assertTrue(all(t['tags'] == 'always' for t in play['pre_tasks']))
        self.assertIn('--tags level1-server', (ROOT / 'scripts/run-remediation.sh').read_text())
        guard = next(t for t in play['pre_tasks'] if t['name'] == 'Verify remediation source is unmodified')
        self.assertIn('golden_cis_status.rc != 0', guard['failed_when'])

    def test_lxc_root_access_removed_only_after_new_connection(self):
        play = yaml.safe_load((ROOT / 'ansible/playbooks/45-provision-lxc-admin.yml').read_text())[0]
        names = [item['name'] for item in play['tasks']]
        self.assertLess(names.index('Verify a fresh administrator SSH connection and root capability'),
                        names.index('Disable temporary root SSH only after recovery proof'))
        check = next(item for item in play['tasks'] if item['name'].startswith('Verify a fresh'))
        argv = check['ansible.builtin.command']['argv']
        self.assertIn('ControlPath=none', argv)
        self.assertIn('StrictHostKeyChecking=yes', argv)
        self.assertIn('sudo -n /usr/bin/id -u && /usr/bin/cat /etc/machine-id', argv)
        self.assertIn('golden_admin_candidate_identity.content | b64decode | trim', check['failed_when'])
        self.assertTrue(check['no_log'])

    def test_lxc_root_cutover_preserves_recovery_if_reload_fails(self):
        play = yaml.safe_load((ROOT / 'ansible/playbooks/45-provision-lxc-admin.yml').read_text())[0]
        cutover = next(item for item in play['tasks'] if item['name'].startswith('Disable temporary root SSH'))
        for allow_reload in (True, False):
            with self.subTest(allow_reload=allow_reload), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                config = root / 'policy.conf'
                original = 'PermitRootLogin prohibit-password\nPasswordAuthentication no\n'
                config.write_text(original)
                config.chmod(0o644)
                path = shlex.quote(str(config))
                mock = root / 'systemctl'
                check = 'true' if allow_reload else f'! grep -qx "PermitRootLogin no" {path}'
                mock.write_text(
                    '#!/bin/sh\n'
                    'case "$1:$2" in\n'
                    '  is-enabled:ssh.service) printf "enabled\\n" ;;\n'
                    '  is-active:ssh.service) printf "active\\n" ;;\n'
                    '  is-enabled:ssh.socket) printf "disabled\\n"; exit 1 ;;\n'
                    '  is-active:ssh.socket) printf "inactive\\n"; exit 3 ;;\n'
                    f'  reload:ssh.service) printf "reload\\n" >> {shlex.quote(str(root / "calls"))}; {check} ;;\n'
                    '  *) exit 99 ;;\n'
                    'esac\n')
                mock.chmod(0o755)
                script = cutover['ansible.builtin.raw'].replace(
                    'config=/etc/ssh/sshd_config.d/00-golden-images.conf', f'config={path}').replace(
                    '/etc/ssh/.golden-root-cutover.XXXXXX', shlex.quote(str(root / '.cutover.XXXXXX'))).replace(
                    '/usr/sbin/sshd -t', 'true').replace('/usr/bin/systemctl', shlex.quote(str(mock)))
                result = subprocess.run(['/bin/sh', '-c', script], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0 if allow_reload else 1, result.stderr)
                self.assertEqual(config.read_text(), original.replace('prohibit-password', 'no') if allow_reload else original)
                self.assertEqual(config.stat().st_mode & 0o777, 0o644)
                self.assertEqual((root / 'calls').read_text().splitlines(), ['reload'] * (1 if allow_reload else 2))
                self.assertFalse(list(root.glob('.cutover.*')))

    def test_lxc_root_cutover_refuses_competing_ssh_owners_before_editing_policy(self):
        play = yaml.safe_load((ROOT / 'ansible/playbooks/45-provision-lxc-admin.yml').read_text())[0]
        cutover = next(item for item in play['tasks'] if item['name'].startswith('Disable temporary root SSH'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / 'policy.conf'
            original = 'PermitRootLogin prohibit-password\nPasswordAuthentication no\n'
            config.write_text(original)
            config.chmod(0o644)
            path = shlex.quote(str(config))
            mock = root / 'systemctl'
            mock.write_text(
                '#!/bin/sh\n'
                'case "$1:$2" in\n'
                '  is-enabled:ssh.service|is-enabled:ssh.socket) printf "enabled\\n" ;;\n'
                '  is-active:ssh.service|is-active:ssh.socket) printf "active\\n" ;;\n'
                f'  reload:ssh.service) printf "reload\\n" >> {shlex.quote(str(root / "calls"))} ;;\n'
                '  *) exit 99 ;;\n'
                'esac\n')
            mock.chmod(0o755)
            script = cutover['ansible.builtin.raw'].replace(
                'config=/etc/ssh/sshd_config.d/00-golden-images.conf', f'config={path}').replace(
                '/etc/ssh/.golden-root-cutover.XXXXXX', shlex.quote(str(root / '.cutover.XXXXXX'))).replace(
                '/usr/sbin/sshd -t', 'true').replace('/usr/bin/systemctl', shlex.quote(str(mock)))
            result = subprocess.run(['/bin/sh', '-c', script], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(config.read_text(), original)
            self.assertFalse((root / 'calls').exists())
            self.assertFalse(list(root.glob('.cutover.*')))


if __name__ == '__main__':
    unittest.main()
