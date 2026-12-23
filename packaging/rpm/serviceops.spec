# Build: rpmbuild --define "version X.Y.Z" -ta dist/serviceops-X.Y.Z.tar.gz
# The source tarball is produced by packaging/build-dist.sh, which strips all
# application source and Dockerfiles out of the tree -- this package installs
# only the CLI, Compose/Helm definitions, and operations tooling. The actual
# application always runs from the pinned, immutable container image named
# in /etc/serviceops/serviceops.env; nothing here is ever built locally.
%global service_user serviceops
%global install_root /opt/serviceops

Name:           serviceops
Version:        %{?version}%{!?version:0.0.0}
Release:        1%{?dist}
Summary:        ServiceOps ITSM platform -- Docker Compose control plane
License:        Proprietary
URL:            https://github.com/awijesundara/ServiceOps
BuildArch:      noarch
Source0:        %{name}-%{version}.tar.gz

Requires:       docker-ce
Requires:       docker-compose-plugin
Requires:       curl
Requires:       openssl
Requires:       bash
Requires:       python3
Requires:       python3-requests
Requires:       tar
Requires:       gzip
Requires:       logrotate
Requires(pre):  shadow-utils
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description
ServiceOps is a self-hosted ITSM platform. This package installs the
`serviceops` lifecycle CLI, Docker Compose service definitions, the
Kubernetes Helm chart, and operations tooling (backup, restore, migration
and upgrade rehearsal). It does not contain application source: every
release runs from an immutable, digest-pinned container image pulled from
the configured registry, so upgrading this package never requires a local
image build.

After installing, run:
    sudo serviceops setup --mode bundled --yes

%prep
%setup -q

%build
# Nothing to compile; this package ships shell/Python control-plane scripts
# and declarative Compose/Helm definitions only.

%install
rm -rf %{buildroot}
install -d -m 0755 %{buildroot}%{install_root}
cp -a . %{buildroot}%{install_root}/
rm -f %{buildroot}%{install_root}/serviceops.spec

install -d -m 0755 %{buildroot}%{_bindir}
ln -sf %{install_root}/serviceops %{buildroot}%{_bindir}/serviceops

install -d -m 0700 %{buildroot}%{_sysconfdir}/serviceops
install -m 0600 .env.example %{buildroot}%{_sysconfdir}/serviceops/serviceops.env.example
install -d -m 0700 %{buildroot}%{_sharedstatedir}/serviceops/backups

install -d -m 0755 %{buildroot}%{_unitdir}
install -m 0644 packaging/systemd/serviceops*.service packaging/systemd/serviceops*.timer %{buildroot}%{_unitdir}/
install -d -m 0755 %{buildroot}%{_sysconfdir}/logrotate.d
install -m 0644 packaging/logrotate/serviceops %{buildroot}%{_sysconfdir}/logrotate.d/serviceops
rm -rf %{buildroot}%{install_root}/packaging

%pre
getent group %{service_user} >/dev/null || groupadd -r %{service_user}
getent passwd %{service_user} >/dev/null || \
  useradd -r -g %{service_user} -d %{install_root} -s /sbin/nologin \
    -c "ServiceOps service account" %{service_user}
# Docker Engine's own package creates this group; membership lets the
# service account use the Docker socket without running as root.
getent group docker >/dev/null && usermod -aG docker %{service_user} || :
exit 0

%post
# .env lives under /etc (not world-writable /opt) with real secrets in it;
# symlink it into the control-plane tree so the unmodified CLI scripts
# (which always read $ROOT_DIR/.env) transparently pick it up.
if [ ! -e %{install_root}/.env ]; then
  ln -s %{_sysconfdir}/serviceops/serviceops.env %{install_root}/.env
fi
if [ ! -L %{install_root}/backups ]; then
  rm -rf %{install_root}/backups
  ln -s %{_sharedstatedir}/serviceops/backups %{install_root}/backups
fi
chown -R %{service_user}:%{service_user} %{install_root} %{_sysconfdir}/serviceops %{_sharedstatedir}/serviceops
chmod 750 %{install_root}
%systemd_post serviceops.service serviceops-health.timer serviceops-backup.timer
cat <<'MSG'

ServiceOps control plane installed to /opt/serviceops.
No database or secrets exist yet. Run:

    sudo serviceops setup --mode bundled --yes

This explicit setup command initializes the database and enables the application,
health-recovery, and verified-backup systemd units.
MSG

%preun
%systemd_preun serviceops.service serviceops-health.timer serviceops-backup.timer

%postun
%systemd_postun_with_restart serviceops.service serviceops-health.timer serviceops-backup.timer

%files
%dir %attr(0750,serviceops,serviceops) %{install_root}
%{install_root}/serviceops
%{install_root}/README.md
%{install_root}/VERSION
%{install_root}/.env.example
%{install_root}/compose.yaml
%{install_root}/compose.external-db.yaml
%{install_root}/compose.blue-green.yaml
%{install_root}/tools
%{install_root}/charts
%{install_root}/docs
%{_bindir}/serviceops
%dir %attr(0700,serviceops,serviceops) %{_sysconfdir}/serviceops
%config(noreplace) %attr(0600,serviceops,serviceops) %{_sysconfdir}/serviceops/serviceops.env.example
%dir %attr(0700,serviceops,serviceops) %{_sharedstatedir}/serviceops
%dir %attr(0700,serviceops,serviceops) %{_sharedstatedir}/serviceops/backups
%{_unitdir}/serviceops*.service
%{_unitdir}/serviceops*.timer
%config(noreplace) %{_sysconfdir}/logrotate.d/serviceops

%changelog
* Wed Dec 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.18-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Nov 24 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.17-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Nov 24 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.16-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Nov 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.15-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Nov 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.14-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 30 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.13-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 30 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.12-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 30 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.11-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 30 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.10-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 29 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.9-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 29 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.8-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 29 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.7-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Oct 28 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.6-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 25 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 25 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.114.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Oct 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.67-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.66-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.65-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.64-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.63-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.62-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.61-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.60-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.59-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Oct 19 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.58-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Oct 19 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.57-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 18 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.56-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 18 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.55-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 18 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.54-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 18 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.53-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 18 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.52-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 18 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.51-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 16 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.50-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 16 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.49-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 16 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.48-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 16 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.47-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.46-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Oct 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.45-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Oct 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.44-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Oct 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.43-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Oct 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.42-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Oct 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.41-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 13 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.40-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 13 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.39-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Oct 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.38-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Oct 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.37-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Oct 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.36-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Oct 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.35-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Oct 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.34-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 11 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.33-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 11 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.32-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 11 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.31-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.30-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.29-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.28-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.27-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.26-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.25-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.24-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.23-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.22-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.21-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.20-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.19-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.18-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.17-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.16-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.15-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.14-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 09 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.13-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 09 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.12-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 09 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.11-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 09 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.10-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 09 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.9-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 09 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.8-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 09 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.7-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 08 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.6-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 08 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 08 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 08 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 08 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Oct 08 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Oct 07 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.113.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 06 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.112.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Oct 06 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.112.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 04 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.112.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Oct 04 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.112.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 03 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.112.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 03 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.111.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 03 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.111.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 03 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.110.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 03 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.110.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Oct 03 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.110.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 02 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.108.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 02 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.108.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 02 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.108.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 02 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.108.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Oct 02 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.108.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 28 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.108.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 28 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.107.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.107.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.107.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.106.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.106.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.106.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.105.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.105.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.11-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.10-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.9-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.8-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.7-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.6-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.104.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.103.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.103.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 26 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.102.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 25 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.102.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 25 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.102.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Sep 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.101.6-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Sep 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.101.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Sep 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.101.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Sep 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.101.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 22 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.101.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 22 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.101.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 22 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.101.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 22 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.100.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 22 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.100.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 22 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.99.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 22 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.99.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.99.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.99.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.98.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.97.7-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.97.6-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.97.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.97.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.97.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.97.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.97.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.97.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 21 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.96.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.95.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.94.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.93.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.93.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.92.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.92.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.92.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.92.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.92.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 20 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.92.0-1
- Add the administrator-controlled, read-only AI incident assistant (disabled by default).

* Wed Sep 16 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.91.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Sep 16 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.91.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Sep 16 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.18-1
- Publish governed release artifacts with synchronized installation documentation.

* Wed Sep 16 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.17-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.16-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.15-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.14-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.13-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.12-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.11-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.10-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.9-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.8-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.7-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.6-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.90.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.89.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.89.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 15 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.88.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.23-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.22-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.21-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.20-1
- Publish governed release artifacts with synchronized installation documentation.

* Mon Sep 14 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.19-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 13 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.18-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 13 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.17-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 13 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.16-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 13 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.15-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 13 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.14-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.13-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.12-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.11-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.10-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.9-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.8-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.7-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.6-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 12 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 11 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.87.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 11 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.86.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 11 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.86.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 11 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.85.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.85.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.83.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.83.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.84.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.83.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.83.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.83.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.82.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.82.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.81.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 10 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.81.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 06 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.80.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Sep 06 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.80.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 05 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.80.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 05 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.80.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 05 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.79.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 05 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.79.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Sat Sep 05 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.79.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 04 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.79.1-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 04 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.79.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 04 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.9-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 04 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.79.0-1
- Publish governed release artifacts with synchronized installation documentation.

* Fri Sep 04 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.9-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 03 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.8-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Sep 03 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.7-1
- Publish governed release artifacts with synchronized installation documentation.

* Tue Sep 01 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.6-1
- Publish governed release artifacts with synchronized installation documentation.

* Thu Aug 27 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.5-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Aug 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.4-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Aug 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.3-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Aug 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.2-1
- Publish governed release artifacts with synchronized installation documentation.

* Sun Aug 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.1-1
- Publish the release image under a repository-owned GHCR package.

* Sun Aug 23 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.78.0-1
- Add explicit packaged-host setup, hardened systemd service management,
  two-minute health recovery, daily verified backups, conservative retention,
  log rotation, and clean build/install testing across EL8/9/10 and Fedora 43/44.
* Tue Jul 28 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.23.3-1
- Security release: Flask 3.1.3, Authlib 1.6.12, requests 2.33.0, Werkzeug 3.1.6.
- build-dist.sh now accepts an image digest to pin packaged installs to an
  immutable repository@sha256:... reference instead of a mutable tag.
* Tue Jul 28 2026 ServiceOps Maintainer <serviceops-maintainer@users.noreply.github.com> - 1.23.2-1
- Initial RPM packaging of the ServiceOps control plane.
