# The programs, units and settings of the SBC. Built by packaging/sbc/Containerfile (stage osbc-rpm), which passes osbc_version and osbc_release and puts the sources
# under %%{_sourcedir}/tree with the paths of files.list. The file list, the modes and the targets are all in files.list.
%global debug_package %{nil}
%global __os_install_post %{nil}
# no links under /usr/lib/.build-id: nothing here is debugged through them, and every package would share the folder
%global _build_id_links none
# static programs, and scripts for /bin/sh: what is needed is written below
AutoReqProv: no

Name:           osbc
Version:        %{osbc_version}
Release:        %{osbc_release}
Summary:        Session border controller: management, configuration and helper services
# the tm module of Kamailio in it (/usr/lib64/osbc/kamailio/tm.so) is GPL-2.0-or-later
License:        AGPL-3.0-only AND GPL-2.0-or-later
URL:            https://github.com/tftsr-llc/tftsr-osbc

Requires:       /bin/sh, coreutils, diffutils, findutils, grep, systemd
# kamailio = 6.1.5-0.el9.rocky: its tm module in this package is built for that build alone
Requires:       kamailio = 6.1.5-0.el9.rocky, kamailio-tls, kamailio-http_client, ngcp-rtpengine, ngcp-rtpengine-kmod-src
Requires:       NetworkManager, chrony, nftables, valkey
# the users below join groups of these packages, and files are given to them
Requires(pre):  /bin/sh, shadow-utils, systemd, kamailio

%description
The programs of the OSBC session border controller, their systemd units, the drop-ins that confine the signalling service and the media relay, and the settings of the host.

%install
tree=%{_sourcedir}/tree
grep -v '^#' "$tree/packaging/osbc/files.list" | while read -r mode src dst; do
	[ -n "$mode" ] || continue
	install -D -p -m "$mode" "$tree/$src" "%{buildroot}$dst"
	echo "%%attr($mode,root,root) $dst"
done > files.rpm
# what the screen above the login says of this system: the product and its version, which every upgrade changes with the package. SSH greets with the product alone: the version
# would tell everybody on the network what to try
case "%{osbc_release}" in
1) shown="%{osbc_version}" ;;
0.test) shown="%{osbc_version} (a test build)" ;;
*) shown="%{osbc_version} (a development build)" ;;
esac
install -d %{buildroot}/etc/issue.d %{buildroot}/usr/share/osbc
printf 'Version         %%s\n\n' "$shown" > %{buildroot}/etc/issue.d/osbc.issue
echo 'OSBC Session Border Controller' > %{buildroot}/usr/share/osbc/ssh-banner
install -d %{buildroot}/usr/share/osbc/console-home %{buildroot}/etc/osbc/tls %{buildroot}/etc/systemd/system/osbc-msrp.socket.d %{buildroot}/etc/systemd/system/osbc-lost.service.d

# The users have fixed ids, at the low end of the system range and away from where packages are given theirs, so that the state they own keeps its owner whatever the order
# of installation. A user or group that is there already is left alone.
%pre
set -e
getent group osbc >/dev/null || groupadd --system --gid 250 osbc
getent passwd osbc >/dev/null || useradd --system --uid 250 --gid 250 --no-create-home --home-dir /var/lib/osbc --shell /usr/sbin/nologin osbc
getent group osbc-sigstatus >/dev/null || groupadd --system --gid 251 osbc-sigstatus
getent passwd osbc-sigstatus >/dev/null || useradd --system --uid 251 --gid 251 --groups kamailio --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-sigstatus
getent group osbc-reaper >/dev/null || groupadd --system --gid 252 osbc-reaper
getent passwd osbc-reaper >/dev/null || useradd --system --uid 252 --gid 252 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-reaper
getent group osbc-crl >/dev/null || groupadd --system --gid 253 osbc-crl
getent passwd osbc-crl >/dev/null || useradd --system --uid 253 --gid 253 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-crl
getent group osbc-ha >/dev/null || groupadd --system --gid 254 osbc-ha
getent passwd osbc-ha >/dev/null || useradd --system --uid 254 --gid 254 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-ha
getent group osbc-logfwd >/dev/null || groupadd --system --gid 255 osbc-logfwd
getent passwd osbc-logfwd >/dev/null || useradd --system --uid 255 --gid 255 --groups systemd-journal --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-logfwd
getent group osbc-lost >/dev/null || groupadd --system --gid 256 osbc-lost
getent passwd osbc-lost >/dev/null || useradd --system --uid 256 --gid 256 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-lost
getent group osbc-i3log >/dev/null || groupadd --system --gid 257 osbc-i3log
getent passwd osbc-i3log >/dev/null || useradd --system --uid 257 --gid 257 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-i3log
getent group osbc-msrp >/dev/null || groupadd --system --gid 258 osbc-msrp
getent passwd osbc-msrp >/dev/null || useradd --system --uid 258 --gid 258 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-msrp
getent group osbc-siprec >/dev/null || groupadd --system --gid 259 osbc-siprec
getent passwd osbc-siprec >/dev/null || useradd --system --uid 259 --gid 259 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-siprec
getent passwd osbc-dialog >/dev/null || useradd --system --uid 260 --gid 259 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-dialog
getent group osbc-cdr >/dev/null || groupadd --system --gid 261 osbc-cdr
getent passwd osbc-cdr >/dev/null || useradd --system --uid 261 --gid 261 --groups kamailio --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-cdr
getent group osbc-trace >/dev/null || groupadd --system --gid 262 osbc-trace
getent passwd osbc-trace >/dev/null || useradd --system --uid 262 --gid 262 --groups kamailio --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-trace
getent group osbc-snmp >/dev/null || groupadd --system --gid 263 osbc-snmp
getent passwd osbc-snmp >/dev/null || useradd --system --uid 263 --gid 263 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-snmp
getent group osbc-console >/dev/null || groupadd --system --gid 264 osbc-console
getent passwd osbc-console >/dev/null || useradd --system --uid 264 --gid 264 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-console
# the operator: the console of the SBC is the shell, and there is no password until the installation sets one (docs/CONSOLE.md)
getent group osbcadmin >/dev/null || groupadd osbcadmin
getent passwd osbcadmin >/dev/null || useradd --gid osbcadmin --no-create-home --home-dir /usr/share/osbc/console-home --shell /usr/sbin/osbc-console --comment "OSBC administrator" osbcadmin

# The last copy goes: nothing of it runs on, and no link to a unit that is gone stays.
%preun
if [ "$1" -eq 0 ]; then
	systemctl --quiet disable --now osbc-api.service osbc-ha.service osbc-apply.path $(grep -v '^#' /usr/share/osbc/units-enabled | grep '^osbc-') || :
fi

%postun
# a release that has no SNMPv3 agent (back from this one), or none at all: the file with the passwords of its users is of no use to anybody. The hash beside it says what
# the agent was set up with, and must not outlive it
if [ ! -e /usr/sbin/osbc-snmp ]; then
	systemctl --quiet stop osbc-snmp.service 2>/dev/null || :
	rm -f /etc/osbc-snmp/osbc.json /var/lib/osbc-apply/osbc-snmp.json.sha256 || :
fi
# An upgrade was undone and the release that came back has no console: its operator gets the shell and the rights of before again. Otherwise nobody could log in.
if [ "$1" -ge 1 ] && [ ! -e /usr/sbin/osbc-console ] && [ -f /var/lib/osbc-console/before/restore ]; then
	# as a unit of its own: the upgrade may run in one that does not see /home
	env -u SYSTEMD_OFFLINE systemd-run --quiet --wait --collect /bin/sh /var/lib/osbc-console/before/restore || /bin/sh /var/lib/osbc-console/before/restore || :
fi

%posttrans
/usr/libexec/osbc-settle

%files -f files.rpm
%dir %attr(0755,root,root) /usr/share/osbc
%dir %attr(0755,root,root) /usr/share/osbc/mibs
%attr(0644,root,root) /etc/issue.d/osbc.issue
%attr(0644,root,root) /usr/share/osbc/ssh-banner
# the home of osbcadmin: empty, and not theirs
%dir %attr(0755,root,root) /usr/share/osbc/console-home
%dir %attr(0755,root,root) /usr/share/licenses/osbc
%dir %attr(0755,root,root) /usr/lib64/osbc
%dir %attr(0755,root,root) /usr/lib64/osbc/kamailio
# where the operator places certificates and private keys: readable by root and the group of the signalling service only
%dir %attr(0710,root,kamailio) /etc/osbc
%dir %attr(0750,root,kamailio) /etc/osbc/tls
%dir %attr(0755,root,root) /etc/systemd/system/osbc-msrp.socket.d
%dir %attr(0755,root,root) /etc/systemd/system/osbc-lost.service.d
