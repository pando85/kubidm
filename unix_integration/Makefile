current_dir = $(shell pwd)

dev_install:
	@ echo "WARNING: THIS WILL BREAK EXISTING UNIXD INSTALLS"
	@ echo "ctrl-c now if this is not what you want"
	@ read
	@ echo "LAST CHANCE"
	@ sleep 5
	ln -s -f $(current_dir)/../platform/linux/kanidm-unixd.service /etc/systemd/system/kubidm-unixd.service
	ln -s -f $(current_dir)/../platform/linux/kanidm-unixd-tasks.service /etc/systemd/system/kubidm-unixd-tasks.service
	ln -s -f $(current_dir)/../target/debug/kubidm-unix /usr/sbin/kubidm-unix
	ln -s -f $(current_dir)/../target/debug/kubidm_ssh_authorizedkeys /usr/sbin/kubidm_ssh_authorizedkeys
	ln -s -f $(current_dir)/../target/debug/kubidm_unixd_tasks /usr/sbin/kubidm_unixd_tasks
	ln -s -f $(current_dir)/../target/debug/kubidm_unixd /usr/sbin/kubidm_unixd
	ln -s -f $(current_dir)/../target/debug/libpam_kubidm.so /lib64/security/pam_kubidm.so
	ln -s -f $(current_dir)/../target/debug/libnss_kubidm.so /usr/lib64/libnss_kubidm.so.2
	# Upstream Kanidm names, see packaging in */Cargo.toml.
	ln -s -f /usr/sbin/kubidm-unix /usr/sbin/kanidm-unix
	ln -s -f /usr/sbin/kubidm_ssh_authorizedkeys /usr/sbin/kanidm_ssh_authorizedkeys
	ln -s -f /usr/sbin/kubidm_unixd_tasks /usr/sbin/kanidm_unixd_tasks
	ln -s -f /usr/sbin/kubidm_unixd /usr/sbin/kanidm_unixd
	ln -s -f /lib64/security/pam_kubidm.so /lib64/security/pam_kanidm.so
	ln -s -f /usr/lib64/libnss_kubidm.so.2 /usr/lib64/libnss_kanidm.so.2
