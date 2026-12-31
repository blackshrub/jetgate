# Caddy with the Coraza module, everything in fixed versions. Go checks each module against its public checksum database.
FROM caddy:2.11.9-builder-alpine@sha256:9b3b78b3c3217d80a9c3b1ed0bef225f88a08b13b6ab49d2acb9c25236ce2d8b AS build
RUN xcaddy build v2.11.9 \
        --with github.com/corazawaf/coraza-caddy/v2@v2.7.1 \
        --with github.com/corazawaf/coraza-coreruleset/crs/v4@v4.32.0 \
    && ./caddy build-info | grep -E 'coraza(-coreruleset/crs/v4)?/?(v3)?\s' | tee /versions \
    && grep -q 'crs/v4.*v4\.32\.0' /versions

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
COPY --from=build /usr/bin/caddy /usr/bin/caddy
