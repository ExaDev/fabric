set -e
# The root of the agent is a disk that was mounted below another root and entered with chroot, as pid1 does.
R=$(mktemp -d)
mount --rbind / "$R"; mount --make-rprivate "$R"
exec chroot "$R" unshare -m sh -ec '
  grep -m1 " / / " /proc/self/mountinfo | cut -c1-90
  mount --make-rprivate /
  mount -t tmpfs tmpfs /tmp; mkdir /tmp/upper /tmp/work /tmp/merged
  mount -t overlay overlay -o lowerdir=/,upperdir=/tmp/upper,workdir=/tmp/work /tmp/merged
  mount --rbind /proc /tmp/merged/proc
  cd /tmp/merged; pivot_root . .
  # The tool resolves the name first, so call umount2(".", MNT_DETACH) itself, as the agent does.
  python3 -c "import ctypes, os; c = ctypes.CDLL(None, use_errno=True); assert c.umount2(b\".\", 2) == 0, os.strerror(ctypes.get_errno())"
  cd /; echo "mounts at the root: $(grep -c " / / " /proc/self/mountinfo)"
  echo x > /probe-file; ls /probe-file; echo "root is now $(stat -f -c %T /)"'
