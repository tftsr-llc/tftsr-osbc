# SPDX-License-Identifier: GPL-3.0-only
# Derived from the upstream Sipwise el/rtpengine.spec (GPL-3.0); it keeps that license.
# RPM spec for the RTPEngine userspace daemon on Enterprise Linux 9.
#
# Derived from the upstream el/rtpengine.spec, reduced to what this build
# needs: the userspace daemon plus the utils package. Transcoding (ffmpeg),
# the recording daemon and the kernel module packages are intentionally not
# built. See docs/RTPENGINE-BUILD.md.
#
# The version is passed in by the Containerfile (rpmbuild --define).

%{!?upstream_version: %{error:upstream_version is not defined; pass --define "upstream_version X"}}

Name:           ngcp-rtpengine
Version:        %{upstream_version}
Release:        2%{?dist}
Summary:        The Sipwise NGCP rtpengine media proxy (userspace, no transcoding)
License:        GPL-3.0-only
# Upstream fixes not in the tag: a TCP control connection could be closed twice (docs/RTPENGINE-BUILD.md).
Patch0:         rtpengine-mr26.3.1.5-tcp-close-race.patch
URL:            https://github.com/sipwise/rtpengine
Source0:        %{name}-%{version}.tar.gz
# Copied from the verified upstream checkout (el/rtpengine.sysusers).
Source1:        rtpengine.sysusers
# SBC-specific configuration and unit hardening (see docs/RTPENGINE-BUILD.md).
Source2:        rtpengine.conf
Source3:        rtpengine-hardening.conf

BuildRequires:  gcc make pkgconfig redhat-rpm-config
BuildRequires:  glib2-devel libcurl-devel openssl-devel pcre2-devel zlib-devel
BuildRequires:  hiredis-devel libpcap-devel libevent-devel json-glib-devel
BuildRequires:  libnftnl-devel iptables-devel mosquitto-devel libjwt-devel
BuildRequires:  libwebsockets-devel opus-devel mariadb-connector-c-devel systemd-devel systemd-rpm-macros
BuildRequires:  gperf perl-IPC-Cmd perl-podlators libatomic ncurses-devel pandoc

# systemd-sysusers (run from the pre scriptlet) comes from systemd.
Requires(pre):  systemd
Requires:       perl-Config-Tiny
Requires:       nc
Provides:       rtpengine = %{version}-%{release}

%description
The Sipwise NGCP rtpengine is a proxy for RTP traffic and other UDP based
media traffic. It is meant to be used with the Kamailio SIP proxy and forms a
drop-in replacement for other RTP and media proxies.

This build contains the userspace daemon only. Transcoding is compiled out,
and in-kernel packet forwarding is not packaged.

%package utils
Summary:        Utilities for NGCP rtpengine
Requires:       perl-interpreter

%description utils
Command line helpers for NGCP rtpengine (rtpengine-ctl, rtpengine-ng-client).

%global binname rtpengine

%prep
%autosetup -p1

%build
%{set_build_flags}
RTPENGINE_VERSION="\"%{version}-%{release}\"" make with_transcoding=no all

%install
%{set_build_flags}
RTPENGINE_VERSION="\"%{version}-%{release}\"" make with_transcoding=no DESTDIR=%{buildroot} install

install -D -p -m644 %{SOURCE1} %{buildroot}%{_sysusersdir}/%{binname}.conf
install -D -p -m644 el/%{binname}.tmpfiles %{buildroot}%{_tmpfilesdir}/%{binname}.conf
install -D -p -m644 el/%{binname}.service %{buildroot}%{_unitdir}/%{binname}.service
install -D -p -m644 el/%{binname}.sysconfig %{buildroot}%{_sysconfdir}/sysconfig/%{binname}
install -D -p -m644 %{SOURCE2} %{buildroot}%{_sysconfdir}/%{binname}/%{binname}.conf
install -D -p -m644 %{SOURCE3} %{buildroot}%{_unitdir}/%{binname}.service.d/hardening.conf
mkdir -p %{buildroot}%{_var}/spool/%{binname}

%pre
%sysusers_create_package %{binname} %{SOURCE1}

%post
%tmpfiles_create %{binname}.conf
%systemd_post %{binname}.service

%preun
%systemd_preun %{binname}.service

%postun
%systemd_postun %{binname}.service

%files
%{_bindir}/%{binname}
%{_sysusersdir}/%{binname}.conf
%{_tmpfilesdir}/%{binname}.conf
%{_unitdir}/%{binname}.service
%dir %{_unitdir}/%{binname}.service.d
%{_unitdir}/%{binname}.service.d/hardening.conf
%config(noreplace) %{_sysconfdir}/sysconfig/%{binname}
# the SBC writes the password of the session database of a pair into this file: the relay's group reads it and nobody else
%attr(0640,root,%{name}) %config(noreplace) %{_sysconfdir}/%{binname}/%{binname}.conf
%attr(0750,%{name},%{name}) %dir %{_var}/spool/%{binname}
%doc LICENSE README.md debian/changelog debian/copyright
%{_mandir}/man8/%{binname}.8*

%files utils
%{_bindir}/%{binname}-ctl
%{_bindir}/%{binname}-ng-client
%{_libexecdir}/%{binname}/%{binname}-get-table
%{_mandir}/man1/%{binname}-ctl.1*
%{_mandir}/man1/%{binname}-ng-client.1*

%changelog
* Tue Dec 08 2026 Packaging <packaging@localhost> - %{version}-2
- Backport the upstream fixes for the double close of a TCP control connection

* Thu Nov 26 2026 Packaging <packaging@localhost> - %{version}-1
- Userspace-only build of upstream tag mr%{version}
