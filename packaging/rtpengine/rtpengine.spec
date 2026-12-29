# SPDX-License-Identifier: GPL-3.0-only
# Derived from the upstream Sipwise el/rtpengine.spec (GPL-3.0); it keeps that license.
# RPM spec for the RTPEngine userspace daemon on Enterprise Linux 9.
#
# Derived from the upstream el/rtpengine.spec, reduced to what this build
# needs: the userspace daemon plus the utils package. Transcoding is built in,
# against OSBC's own audio-only FFmpeg (osbc-ffmpeg.spec), spandsp, bcg729 and
# opus. The recording daemon and the kernel module packages are intentionally
# not built. See docs/RTPENGINE-BUILD.md.
#
# The version is passed in by the Containerfile (rpmbuild --define).

%{!?upstream_version: %{error:upstream_version is not defined; pass --define "upstream_version X"}}

Name:           ngcp-rtpengine
Version:        %{upstream_version}
Release:        10%{?dist}
Summary:        The Sipwise NGCP rtpengine media proxy (userspace, audio transcoding)
License:        GPL-3.0-only
# Upstream fixes not in the tag: a TCP control connection could be closed twice (docs/RTPENGINE-BUILD.md).
Patch0:         rtpengine-mr26.3.1.5-tcp-close-race.patch
Patch1:         rtpengine-mr26.3.1.5-redis-endpoint-log.patch
# An answer that is too large is an error, not the end of the process (docs/SDP-LIMITS.md).
Patch2:         rtpengine-mr26.3.1.5-reply-size.patch
# Our own: an encoder that cannot be set up, or a huge packet time, no longer ends the process
Patch3:         rtpengine-mr26.3.1.5-encoder-failure.patch
# Our own: transcode only when the control protocol asked for it, never because two descriptions disagree
Patch4:         rtpengine-mr26.3.1.5-asked-transcoding.patch
# A session that cannot be loaded in its new version stays in the one that was there (docs/HA-REPLICATION.md).
Patch5:         rtpengine-mr26.3.1.5-keep-session.patch
# Offers and answers go on while "active" writes every session to the peer (a takeover).
Patch6:         rtpengine-mr26.3.1.5-active-lets-calls-in.patch
URL:            https://github.com/sipwise/rtpengine
Source0:        %{name}-%{version}.tar.gz
# Copied from the verified upstream checkout (el/rtpengine.sysusers).
Source1:        rtpengine.sysusers
# SBC-specific configuration, unit hardening and the forwarding mode (see docs/RTPENGINE-BUILD.md).
Source2:        rtpengine.conf
Source3:        rtpengine-hardening.conf
Source4:        forwarding.sh
Source5:        start.sh
Source6:        rtpengine-forwarding.service
Source7:        rtpengine-forwarding.conf

BuildRequires:  gcc make pkgconfig redhat-rpm-config
BuildRequires:  glib2-devel libcurl-devel openssl-devel pcre2-devel zlib-devel
BuildRequires:  hiredis-devel libpcap-devel libevent-devel json-glib-devel
BuildRequires:  libnftnl-devel iptables-devel mosquitto-devel libjwt-devel
BuildRequires:  libwebsockets-devel opus-devel mariadb-connector-c-devel systemd-devel systemd-rpm-macros
BuildRequires:  gperf perl-IPC-Cmd perl-podlators libatomic ncurses-devel pandoc
BuildRequires:  osbc-ffmpeg-devel spandsp-devel bcg729-devel

# the relay's codec libraries from OSBC's own folder (its run path); everything else it links is required by soname
# The codec libraries, at least at the versions of this build, which are the ones on the media: an upgrade by the tool of an earlier release names the six packages
# alone, and takes a newer library because the relay requires it (docs/UPGRADE.md).
Requires:       osbc-ffmpeg-libs%{?_isa} >= %(rpm -q --qf '%%{VERSION}-%%{RELEASE}' osbc-ffmpeg-libs)
Requires:       spandsp%{?_isa} >= %(rpm -q --qf '%%{VERSION}-%%{RELEASE}' spandsp)
Requires:       bcg729%{?_isa} >= %(rpm -q --qf '%%{VERSION}-%%{RELEASE}' bcg729)
Requires:       libtiff%{?_isa} >= %(rpm -q --qf '%%{VERSION}-%%{RELEASE}' libtiff)
Requires:       libjpeg-turbo%{?_isa} >= %(rpm -q --qf '%%{VERSION}-%%{RELEASE}' libjpeg-turbo)
Requires:       libwebp%{?_isa} >= %(rpm -q --qf '%%{VERSION}-%%{RELEASE}' libwebp)
Requires:       jbigkit-libs%{?_isa} >= %(rpm -q --qf '%%{VERSION}-%%{RELEASE}' jbigkit-libs)
# systemd-sysusers (run from the pre scriptlet) comes from systemd.
Requires(pre):  systemd
Requires:       perl-Config-Tiny
Requires:       nc
# rtpengine-forwarding.service loads the module (modprobe, rmmod: kmod) and makes its nftables rules (nft: nftables)
Requires:       kmod
Requires:       nftables
Provides:       rtpengine = %{version}-%{release}

%description
The Sipwise NGCP rtpengine is a proxy for RTP traffic and other UDP based
media traffic. It is meant to be used with the Kamailio SIP proxy and forms a
drop-in replacement for other RTP and media proxies.

This build contains the daemon only. It can transcode audio between G.711, G.722,
Opus and G.729; a call is transcoded only when its signalling asks for it. Media is forwarded
in the kernel when the nft_rtpengine module is installed and loads (rtpengine-forwarding),
and in userspace otherwise. The module is not built here: ngcp-rtpengine-kmod-src has its
source, built for one kernel at image build time.

%package utils
Summary:        Utilities for NGCP rtpengine
Requires:       perl-interpreter

%description utils
Command line helpers for NGCP rtpengine (rtpengine-ctl, rtpengine-ng-client).

%package kmod-src
Summary:        Source of the nft_rtpengine kernel module (in-kernel media forwarding)
License:        GPL-3.0-only
BuildArch:      noarch

%description kmod-src
The source of the nft_rtpengine kernel module of NGCP rtpengine, from the same
upstream tree as the daemon (kernel-module/). The module is built against the
kernel of an image (kernel-devel of that kernel) when the image is made, see
packaging/appliance and docs/RTPENGINE-BUILD.md. Nothing is built from it here.

%global binname rtpengine
%global ffdir %{_libdir}/osbc-ffmpeg

%prep
%autosetup -p1

%build
%{set_build_flags}
export PKG_CONFIG_PATH=%{ffdir}/lib/pkgconfig
export LDFLAGS="$LDFLAGS -Wl,-rpath,%{ffdir}/lib"
# the daemon only: with transcoding, the top level target would build the recording daemon too
RTPENGINE_VERSION="\"%{version}-%{release}\"" make with_transcoding=yes -C daemon

%install
%{set_build_flags}
export PKG_CONFIG_PATH=%{ffdir}/lib/pkgconfig
export LDFLAGS="$LDFLAGS -Wl,-rpath,%{ffdir}/lib"
RTPENGINE_VERSION="\"%{version}-%{release}\"" make with_transcoding=yes -C daemon DESTDIR=%{buildroot} install
# the utilities, as the top level install target puts them
install -d -m755 %{buildroot}%{_libexecdir}/%{binname} %{buildroot}%{_bindir} %{buildroot}%{_mandir}/man1
install -p -m755 utils/%{binname}-get-table %{buildroot}%{_libexecdir}/%{binname}/
install -p -m755 utils/%{binname}-ctl utils/%{binname}-ng-client %{buildroot}%{_bindir}/
install -p -m644 utils/%{binname}-ctl.1 utils/%{binname}-ng-client.1 %{buildroot}%{_mandir}/man1/

install -D -p -m644 %{SOURCE1} %{buildroot}%{_sysusersdir}/%{binname}.conf
install -D -p -m644 el/%{binname}.tmpfiles %{buildroot}%{_tmpfilesdir}/%{binname}.conf
install -D -p -m644 el/%{binname}.service %{buildroot}%{_unitdir}/%{binname}.service
install -D -p -m644 el/%{binname}.sysconfig %{buildroot}%{_sysconfdir}/sysconfig/%{binname}
install -D -p -m644 %{SOURCE2} %{buildroot}%{_sysconfdir}/%{binname}/%{binname}.conf
install -D -p -m644 %{SOURCE3} %{buildroot}%{_unitdir}/%{binname}.service.d/hardening.conf
install -D -p -m755 %{SOURCE4} %{buildroot}%{_libexecdir}/%{binname}/forwarding
install -D -p -m755 %{SOURCE5} %{buildroot}%{_libexecdir}/%{binname}/start
install -D -p -m644 %{SOURCE6} %{buildroot}%{_unitdir}/%{binname}-forwarding.service
install -D -p -m644 %{SOURCE7} %{buildroot}%{_unitdir}/%{binname}.service.d/forwarding.conf
mkdir -p %{buildroot}%{_var}/spool/%{binname}

# Source of the kernel module, as the kmod-src package (the same files as the upstream DKMS package, without the DKMS parts).
KMOD_SRC=%{buildroot}%{_usrsrc}/%{name}-kmod-%{version}
install -d -m755 $KMOD_SRC
install -p -m644 kernel-module/Makefile kernel-module/extmap_filter.inc.c kernel-module/nft_rtpengine.c kernel-module/nft_rtpengine.h kernel-module/common_stats.h kernel-module/*.inc $KMOD_SRC/
install -p -m755 kernel-module/gen-rtpengine-kmod-flags $KMOD_SRC/
install -p -m644 LICENSE $KMOD_SRC/LICENSE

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
%{_libexecdir}/%{binname}/forwarding
%{_libexecdir}/%{binname}/start
%{_unitdir}/%{binname}-forwarding.service
%{_unitdir}/%{binname}.service.d/forwarding.conf
%{_mandir}/man8/%{binname}.8*

%files kmod-src
%dir %{_usrsrc}/%{name}-kmod-%{version}
%{_usrsrc}/%{name}-kmod-%{version}/*

%files utils
%{_bindir}/%{binname}-ctl
%{_bindir}/%{binname}-ng-client
%{_libexecdir}/%{binname}/%{binname}-get-table
%{_mandir}/man1/%{binname}-ctl.1*
%{_mandir}/man1/%{binname}-ng-client.1*

%changelog
* Tue Dec 29 2026 Packaging <packaging@localhost> - %{version}-10
- Do not hold calls up while "active" writes every session to the session database

* Sun Dec 27 2026 Packaging <packaging@localhost> - %{version}-9
- Do not transcode into a leg because of the codec it was made with: the copy of a call by its own legs was transcoded

* Sun Dec 27 2026 Packaging <packaging@localhost> - %{version}-8
- Keep the version of a session that is there when a new one from the session database cannot be loaded

* Fri Dec 25 2026 Packaging <packaging@localhost> - %{version}-7
- No T.38 gateway; forward telephone-event the other end does not list; drop a packet time above 200 ms where the description is read

* Fri Dec 25 2026 Packaging <packaging@localhost> - %{version}-6
- Do not end the process on a description that makes an encoder fail; transcode only when asked

* Fri Dec 25 2026 Packaging <packaging@localhost> - %{version}-5
- Build with transcoding (osbc-ffmpeg, spandsp, bcg729, opus)

* Thu Dec 24 2026 Packaging <packaging@localhost> - %{version}-4
- Refuse an SDP and a reply that are too large for the control protocol instead of ending the process

* Tue Dec 08 2026 Packaging <packaging@localhost> - %{version}-2
- Backport the upstream fixes for the double close of a TCP control connection

* Thu Nov 26 2026 Packaging <packaging@localhost> - %{version}-1
- Userspace-only build of upstream tag mr%{version}
