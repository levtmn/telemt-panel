# Contract test image for the node bootstrap (design 10.1, 10.2, M6 criteria).
#
# A Debian 12 container with a REAL sshd, sudo, visudo, useradd and python3, and a systemd-less
# stub: there is no init here, so `/run/systemd/system` exists as an empty directory and
# `systemctl` is a stub that logs its calls and says every unit is inactive. Everything the
# contract is about (users, sshd forced command, sudoers, file permissions, the helper's argument
# validation) is real. The bootstrap script and the helper are NOT in the image: the test builds
# the script from the repository and copies it in, so the image never goes stale.
FROM debian:12

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server openssh-client sudo python3-minimal nftables ca-certificates \
      util-linux procps iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && ssh-keygen -A \
 && mkdir -p /run/sshd /run/systemd/system \
 && : > /lib/systemd/systemd-timesyncd \
 && chmod 755 /lib/systemd/systemd-timesyncd

# systemctl stub: log the call and keep a tiny state (enabled / active units) so that a second run
# of the bootstrap sees what the first one did; `--version` looks like systemd
RUN printf '%s\n' \
  '#!/bin/sh' \
  'echo "systemctl $*" >> /var/log/systemctl-stub.log' \
  'S=/var/lib/systemctl-stub; mkdir -p "$S"; touch "$S/active" "$S/enabled"' \
  'sub="$1"; shift' \
  'last=""; for a in "$@"; do last="$a"; done' \
  'case "$sub" in' \
  '  --version) echo "systemd 252 (252.22-1~deb12u1)"; exit 0 ;;' \
  '  is-active) if grep -qxF "$last" "$S/active"; then echo active; exit 0; fi; echo inactive; exit 3 ;;' \
  '  is-enabled) if grep -qxF "$last" "$S/enabled"; then echo enabled; exit 0; fi; echo disabled; exit 1 ;;' \
  '  enable) now=0; for a in "$@"; do case "$a" in --now) now=1 ;; --*) ;; *) echo "$a" >> "$S/enabled"; [ "$now" = 1 ] && echo "$a" >> "$S/active" ;; esac; done; exit 0 ;;' \
  '  start|restart) echo "$last" >> "$S/active"; exit 0 ;;' \
  '  show) exit 0 ;;' \
  'esac' \
  'exit 0' > /usr/bin/systemctl \
 && chmod 755 /usr/bin/systemctl \
 && ln -sf /usr/bin/systemctl /bin/systemctl

# the host key the sshd of this image presents is the one the bootstrap prints
CMD ["sleep", "infinity"]
