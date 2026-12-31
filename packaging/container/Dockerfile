# The container image. packaging/container/build.sh builds it, and gives it the folder of the programs under the name "programs".
# Below the program is nothing, because it is static and has the root certificates inside.

FROM scratch AS files
# The number stays the same in every version, because files in the volume belong to it.
COPY <<END /etc/passwd
root:x:0:0:root:/:/sbin/nologin
jetgate:x:10001:10001:jetgate:/var/lib/jetgate:/sbin/nologin
END
COPY <<END /etc/group
root:x:0:
jetgate:x:10001:
END
COPY packaging/files/jetgate.conf /etc/jetgate/
COPY <<END /etc/jetgate/sites/log.conf
# docker logs shows the requests. In a container, "docker exec NAME jetgate reload" applies a change of this folder.
log /dev/stdout
END
COPY <<END /etc/jetgate/sites/docker.conf
# Containers with the label jetgate.site get their site by themselves. This needs the socket of Docker in this container:
#   --volume /var/run/docker.sock:/var/run/docker.sock
docker
END
COPY packaging/welcome/index.html /usr/share/jetgate/welcome/
COPY LICENSE licenses/GPL-3.0.txt /usr/share/doc/jetgate/
COPY crates/firewall/src/injection/LICENSE /usr/share/doc/jetgate/LICENSE.libinjection
COPY crates/firewall/crs/LICENSE /usr/share/doc/jetgate/LICENSE.coreruleset
COPY licenses/firewall-model.txt /usr/share/doc/jetgate/LICENSE.model
COPY packaging/files/LICENSE.dependencies /usr/share/doc/jetgate/
# These lines only create the folders. The workers write large bodies to /var/tmp, so it belongs to their user.
WORKDIR /var/lib/jetgate
WORKDIR /var/log/jetgate
USER 10001:10001
WORKDIR /var/tmp

FROM scratch
# The folders of the programs have the names that Linux gives the processors: x86_64 for amd64, aarch64 for arm64.
ARG TARGETARCH
ARG MACHINE=${TARGETARCH/amd64/x86_64}
ARG MACHINE=${MACHINE/arm64/aarch64}
COPY --chmod=755 --from=programs $MACHINE-musl/jetgate /usr/bin/jetgate
COPY --from=files / /
ARG VERSION LICENSE
LABEL org.opencontainers.image.source=https://github.com/blackshrub/jetgate \
  org.opencontainers.image.version=$VERSION \
  org.opencontainers.image.licenses=$LICENSE
EXPOSE 80 443 443/udp
VOLUME /var/lib/jetgate
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=1s CMD ["/usr/bin/jetgate", "status"]
ENTRYPOINT ["/usr/bin/jetgate"]
CMD ["/etc/jetgate"]
