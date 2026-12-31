//! A program in a guest that has files of `/workspace` open while its microVM goes on somewhere else.

/// Opens two files, one of which then gets another name and one none, and waits for [`GO_ON`]. After that it writes to each through the descriptor that it had, and reads each through another one. What it reads comes from the host, because the kernel has to forget what it knows of the files. It also ends if one of that fails.
pub const HOLD: &str = "(trap 'touch /run/done' EXIT; cd /workspace; echo before > kept; echo before > deleted; exec 3>>kept 4<kept 5>>deleted 6<deleted; \
    mv kept renamed; rm deleted; echo new > deleted; touch /run/held; while [ ! -e /run/go ]; do sleep 0.1; done; \
    echo after >&3; echo after >&5; echo 3 > /proc/sys/vm/drop_caches; cat <&4 > /run/read; cat <&6 >> /run/read) > /dev/null 2>&1 & \
    while [ ! -e /run/held ]; do sleep 0.1; done";

/// Has the program of [`HOLD`] go on. Prints what it read from the renamed file and from the deleted one, and then what is at the two paths.
pub const GO_ON: &str = "touch /run/go; while [ ! -e /run/done ]; do sleep 0.1; done; cat /run/read /workspace/renamed /workspace/deleted";

/// What [`GO_ON`] prints if the program still has the files that it opened.
pub const WENT_ON: &str = "before\nafter\nbefore\nafter\nbefore\nafter\nnew\n";
