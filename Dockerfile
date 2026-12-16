# Use the same reviewed root filesystem as the offline OCI builder.
FROM scratch
ARG TARGETARCH
ARG REVISION
ADD dist/runtime/${TARGETARCH}.tar /
LABEL org.opencontainers.image.revision=${REVISION} \
      org.opencontainers.image.source=https://github.com/ikeniborn/outbound-proxy
ENV PATH=/usr/local/bin:/usr/bin:/bin
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/proxy"]
