# reflex-test-agent: wazuh-agent 4.14.11 + iptables + reflex-fw. Built on the Reflex host by scripts/test-agent/setup.sh.
# Spec 8.1 [REQ-TEST-001, REQ-CISO-029]. The base digest is the multi-arch index digest in deploy/reflex-host/image-lock.json.
FROM wazuh/wazuh-agent:4.14.11@sha256:24b5a0e2352e993ef2ef928c43964625dae12a3a39521feaefbffee419955554
ARG PYTHON3_PIN
USER root
# Base OS is Amazon Linux 2023 (P-03.1, preflight record, build session, 2026-12-13); every version pinned (REQ-CISO-029).
# iptables-nft provides iptables and ip6tables (nft backend) with the comment match; util-linux-core provides flock.
# python3 is pinned to the version AL2023 serves (deploy/test-agent/python3.pin, passed by setup.sh); an empty
# argument fails the build, because "python3-" names no package.
# Erratum E-05: the base's OS packages fail the 10.6 image scan, so the build first applies the AL2023 security
# updates from one fixed, immutable AL2023 release (--releasever pinned, never "latest"; the upgrade installs no
# new package), then installs the pinned packages from that same release and fails unless rpm reports exactly them.
RUN test -n "${PYTHON3_PIN}" \
 && dnf upgrade -y --security --releasever=2023.12.20261211 \
 && dnf install -y --releasever=2023.12.20261211 \
      iptables-nft-1.8.8-3.amzn2023.0.2 util-linux-core-2.37.4-1.amzn2023.0.7 "python3-${PYTHON3_PIN}" \
 && rpm -q iptables-nft-1.8.8-3.amzn2023.0.2 util-linux-core-2.37.4-1.amzn2023.0.7 "python3-${PYTHON3_PIN}" \
 && dnf clean all && rm -rf /var/cache/dnf
COPY --chown=root:wazuh --chmod=0750 wazuh/active-response/reflex-fw        /var/ossec/active-response/bin/reflex-fw
COPY --chown=root:root  --chmod=0750 wazuh/active-response/reflex-fw-sweeper /usr/local/sbin/reflex-fw-sweeper
COPY --chown=root:wazuh --chmod=0640 deploy/test-agent/reflex-fw-allow.txt   /var/ossec/etc/reflex-fw-allow.txt
COPY --chown=root:wazuh --chmod=0640 deploy/test-agent/ossec-agent.conf      /var/ossec/etc/ossec.conf
COPY --chown=root:root  --chmod=0755 deploy/test-agent/entrypoint-wrapper.sh /usr/local/sbin/reflex-entrypoint
RUN touch /var/log/reflex-selftest.log && chmod 0644 /var/log/reflex-selftest.log
# The base image's CMD is null (P-03.2), so no CMD is repeated here.
ENTRYPOINT ["/usr/local/sbin/reflex-entrypoint"]
