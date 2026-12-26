set -e
# The root of the agent is a disk that was mounted below another root and entered with chroot, as pid1 does.
R=$(mktemp -d)
mount --rbind / "$R"; mount --make-rprivate "$R"
exec chroot "$R" unshare -m sh -ec '
  grep -m1 " / / " /proc/self/mountinfo | cut -c1-90
  mount --make-rprivate /
  mount -t tmpfs tmpfs /tmp; mkdir /tmp/upper /tmp/work /tmp/merged
  mount -t overlay overlay -o lowerdir=/,upperdir=/tmp/upper,workdir=/tmp/work /tmp/merged
  cd /tmp/merged; pivot_root . .; umount -l .; cd /
  echo x > /probe-file; ls /probe-file; echo "root is now $(stat -f -c %T /)"'
