ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server sudo iproute2 python3 && rm -rf /var/lib/apt/lists/* && useradd -m -s /bin/bash audit && usermod -p '*' audit && mkdir -p /run/sshd && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub
COPY listeners.py /opt/lab-listeners.py
COPY snapshot.sh /opt/lab-snapshot.sh
RUN chmod 755 /opt/lab-snapshot.sh
CMD ["sleep", "infinity"]
