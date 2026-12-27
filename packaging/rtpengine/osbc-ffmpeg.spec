# SPDX-License-Identifier: AGPL-3.0-only
# OSBC's own audio-only FFmpeg libraries for the media relay (docs/design/transcoding.md section 2). Only the codecs below are
# compiled in: the relay reads RTP from anyone, so what it does not need is not there. The libraries live in their own folder and
# are found through the relay's run path, so they never stand in for a distribution's FFmpeg.

# FFmpeg does not build reliably with the distribution's LTO flags.
%define _lto_cflags %{nil}
%global debug_package %{nil}
%global ffdir %{_libdir}/osbc-ffmpeg

Name:           osbc-ffmpeg
Version:        7.1.6
Release:        1%{?dist}
Summary:        Audio-only FFmpeg libraries for the OSBC media relay
License:        LGPL-2.1-or-later
URL:            https://ffmpeg.org/
Source0:        https://ffmpeg.org/releases/ffmpeg-%{version}.tar.xz

BuildRequires:  gcc make pkgconfig redhat-rpm-config diffutils opus-devel

%description
The FFmpeg libraries the OSBC media relay transcodes with, built with everything switched off except G.711, G.722, Opus, comfort
noise, 16-bit PCM, the WAV reader and the file protocol.

%package libs
Summary:        %{summary}

%description libs
The FFmpeg libraries the OSBC media relay transcodes with (G.711, G.722, Opus, comfort noise, 16-bit PCM).

%package devel
Summary:        Headers of osbc-ffmpeg-libs
Requires:       osbc-ffmpeg-libs%{?_isa} = %{version}-%{release}

%description devel
Headers and pkg-config files of osbc-ffmpeg-libs, to build the media relay with.

%prep
%autosetup -n ffmpeg-%{version}

%build
# not the usual %%configure: FFmpeg's script is its own
./configure --prefix=%{ffdir} --libdir=%{ffdir}/lib --shlibdir=%{ffdir}/lib --incdir=%{ffdir}/include \
    --extra-cflags="%{build_cflags}" --extra-ldflags="%{build_ldflags}" \
    --enable-shared --disable-static --disable-stripping --disable-everything --disable-autodetect --disable-programs --disable-network \
    --disable-doc --disable-avdevice --disable-postproc --disable-x86asm --enable-libopus \
    --enable-encoder=pcm_mulaw,pcm_alaw,pcm_s16le,adpcm_g722,libopus,comfortnoise \
    --enable-decoder=pcm_mulaw,pcm_alaw,pcm_s16le,adpcm_g722,libopus,comfortnoise \
    --enable-demuxer=wav --enable-protocol=file
make %{?_smp_mflags}

%install
make DESTDIR=%{buildroot} install
rm -rf %{buildroot}%{ffdir}/share

%files libs
%license COPYING.LGPLv2.1 LICENSE.md
%dir %{ffdir}
%dir %{ffdir}/lib
%{ffdir}/lib/lib*.so.*

%files devel
%{ffdir}/include
%{ffdir}/lib/lib*.so
%{ffdir}/lib/pkgconfig

%changelog
* Fri Dec 25 2026 Packaging <packaging@localhost> - 7.1.6-1
- Audio-only build for the OSBC media relay
