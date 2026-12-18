"""Run the opt-in VPS lifecycle test in a disposable, offline Debian guest on Windows."""
import ctypes
import hashlib
import io
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess as sp
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / 'artifacts' / 'vps-lab'
sys.path.insert(0, str(LAB / 'libs'))
import pycdlib


def verify_file(path, digest):
    with open(path, 'rb') as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError(f'Unexpected file: {path}')


def protect(value):
    class Blob(ctypes.Structure):
        _fields_ = [('size', ctypes.c_uint), ('ptr', ctypes.c_void_p)]

    buf = ctypes.create_string_buffer(value)
    src = Blob(len(value), ctypes.addressof(buf))
    dest = Blob()
    if not ctypes.windll.crypt32.CryptProtectData(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(dest)):
        raise ValueError("DPAPI unavailable")
    try:
        return ctypes.string_at(dest.ptr, dest.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(dest.ptr))


def make_iso(password):
    hashed = sp.check_output(['C:/Program Files/Git/usr/bin/openssl.exe', 'passwd', '-6', '-stdin'],
                             input=password.encode('ascii') + b'\n', creationflags=sp.CREATE_NO_WINDOW).decode('ascii').strip()
    if not hashed.startswith('$6$'):
        raise ValueError("Unable to hash temporary guest password")
    script = r"""#cloud-config
disable_root: false
ssh_pwauth: true
ssh_deletekeys: true
ssh_genkeytypes: ['ed25519']
users:
  - name: root
    lock_passwd: false
    passwd: 'HASH'
write_files:
  - path: /etc/ssh/sshd_config.d/00-lab.conf
    permissions: '0600'
    content: |
      HostKey /etc/ssh/ssh_host_ed25519_key
      PermitRootLogin yes
      PasswordAuthentication yes
      UseDNS no
  - path: /opt/lab-download
    permissions: '0755'
    content: |
      #!/bin/bash
      set -eu
      [[ "$*" == *"https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-linux-amd64.tar.gz -o /opt/carbonvpn-node/stage/archive.tgz" ]]
      if test -f /run/carbon-lab-corrupt; then
          printf 'bad download' > /opt/carbonvpn-node/stage/archive.tgz
          exit 0
      fi
      cp /opt/lab.tgz /opt/carbonvpn-node/stage/archive.tgz
runcmd:
  - |
    set -eu
    mkdir -p /mnt/source
    mount -o ro /dev/sr0 /mnt/source
    cp /mnt/source/pinned.tgz /opt/lab.tgz
    umount /mnt/source
    install -m 755 /opt/lab-download /usr/bin/curl
    test -f /etc/ssh/ssh_host_ed25519_key
    echo 'root:HASH' | chpasswd -e
    systemctl restart ssh
    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print "VM_ONLINE",$2}' >/dev/ttyS0
""".replace('HASH', hashed)
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge='1.09', vol_ident='CIDATA')
    for key, alias, data in [('user-data', 'USER.DAT', script),
                             ('meta-data', 'META.DAT', 'instance-id: test-carbon\nlocal-hostname: test-debian\n')]:
        contents = data.encode('utf-8')
        iso.add_fp(io.BytesIO(contents), len(contents), '/' + alias + ';1', rr_name=key, joliet_path='/' + key)
    iso.add_file('../singbox.tar.gz', '/PINNED.TGZ;1', rr_name='pinned.tgz', joliet_path='/pinned.tgz')
    iso.write('seed.iso')
    iso.close()


def run_tests(guest, log, ssh, password):
    start = time.monotonic()
    while guest.poll() is None and time.monotonic() - start < 240:
        time.sleep(1)
        try:
            content = log.read_bytes().decode('ascii', 'ignore')
        except OSError:
            continue
        pin = re.search(r'VM_ONLINE (SHA256:[a-zA-Z0-9+/]{43})', content)
        if pin:
            break
    else:
        raise TimeoutError("Debian guest not ready")
    print("Debian ready. Verifying SSH, lifecycle and the eight-minute recovery timer.", flush=True)
    file = LAB / 'vm-active'
    file.write_bytes(protect(f'{ssh}\n{pin[1]}\n{password}'.encode('ascii')))
    sp.run(['dotnet', 'test', 'tests/CarbonVPN.Tests', '-c', 'Release', '-p:Platform=x64',
            '-p:VpsLoopbackLab=true', '-p:BaseOutputPath=bin/vps-lab/', '--no-restore',
            '--filter', 'FullyQualifiedName~DebianLabTests',
            '--logger', 'console;verbosity=detailed'], cwd=ROOT, timeout=1100, check=True,
           env={**os.environ, 'CARBONVPN_DEBIAN_LAB': str(file)})


def main():
    os.chdir(LAB)
    verify_file('qemu/qemu-system-x86_64.exe', 'eb707cb52de285593b7c40f86276564520e238b492844e5ddd93b8b569f4240c')
    verify_file('debian.qcow2', 'bb108e06add4bcab69b0a4d2129d5cdb9024c51a996d9b8c0ff83993e07db3cb')
    verify_file('../singbox.tar.gz', '24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33')
    log = Path(f'boot-{time.monotonic_ns()}.log')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        ssh = sock.getsockname()[1]
    password = secrets.token_urlsafe(27)
    args = ['qemu/qemu-system-x86_64.exe', '-L', 'qemu/share', '-machine', 'pc,accel=tcg', '-cpu', 'max',
            '-m', '768', '-smp', '2', '-no-reboot', '-display', 'none', '-monitor', 'none', '-serial', 'file:' + str(log),
            '-snapshot', '-drive', 'file=debian.qcow2,if=virtio,format=qcow2', '-cdrom', 'seed.iso', '-boot', 'c',
            '-nic', f'user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:{ssh}-:22']
    transient = [Path('seed.iso'), Path('vm-active'), log]
    if any(p.exists() for p in transient):
        raise ValueError('Previous guest files detected, check the lab first')
    try:
        make_iso(password)
        with sp.Popen(args, stdin=sp.DEVNULL, stdout=sp.DEVNULL, creationflags=sp.CREATE_NO_WINDOW) as guest:
            try:
                run_tests(guest, log, ssh, password)
            finally:
                if guest.poll() is None:
                    guest.terminate()
                    guest.wait(timeout=10)
    finally:
        for path in transient:
            path.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
