ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server && rm -rf /var/lib/apt/lists/* && useradd -m -s /bin/bash audit && usermod -p '*' audit && mkdir -p /run/sshd && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub && printf 'phase-a-remote-fixture\n' > /etc/phase-a-target
RUN printf '%s\n' 'Port 22' 'HostKey /etc/ssh/ssh_host_rsa_key' 'PubkeyAuthentication yes' 'PasswordAuthentication no' 'KbdInteractiveAuthentication no' 'PermitRootLogin no' 'PermitEmptyPasswords no' 'UsePAM yes' 'AllowUsers audit' 'AuthorizedKeysFile .ssh/authorized_keys' 'Subsystem sftp internal-sftp' > /etc/ssh/sshd_config && chmod 644 /etc/ssh/sshd_config
CMD ["sleep", "infinity"]
