FROM yaradec-yara:4.5.8 AS build

COPY native/exact_scanner.c /tmp/exact_scanner.c
COPY native/security_probe.c /tmp/security_probe.c
RUN gcc -std=c11 -O2 -Wall -Wextra -Werror \
      -DYARA_COMMIT='"84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"' \
      /tmp/exact_scanner.c -lyara -ljansson -lcrypto -o /tmp/exact-scanner \
    && gcc -std=c11 -O2 -Wall -Wextra -Werror \
      /tmp/security_probe.c -o /tmp/security-probe \
    && test "$(yara --version)" = "4.5.8" \
    && test "$(yarac --version)" = "4.5.8"

FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends libjansson4 libmagic1 libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 scanner \
    && useradd --no-create-home --uid 10001 --gid 10001 --shell /usr/sbin/nologin scanner
COPY --from=build /usr/local/bin/yarac /usr/local/bin/yarac
COPY --from=build /usr/local/lib/libyara.so* /usr/local/lib/
COPY --from=build /tmp/exact-scanner /opt/yaradec/exact-scanner
COPY --from=build /tmp/security-probe /opt/yaradec/security-probe
COPY deploy/native/job.sh /opt/yaradec/job
RUN chmod 0555 /opt/yaradec/job /opt/yaradec/exact-scanner \
      /opt/yaradec/security-probe /usr/local/bin/yarac \
    && ldconfig
LABEL org.opencontainers.image.title="YaraDec exact native sandbox payload" \
      org.opencontainers.image.version="4.5.8-phase12" \
      io.yaradec.yara.commit="84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"
USER 10001:10001
ENTRYPOINT ["timeout", "-s", "KILL", "55", "/opt/yaradec/job"]
