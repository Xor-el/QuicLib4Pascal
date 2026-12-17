# The endpoint image of the QUIC interop runner. The program is compiled before the image is
# built, so the build context holds it beside this file and run_endpoint.sh, and the build
# needs no network beyond the base image. quic-interop-peers.json pins that image.
ARG BASE=martenseemann/quic-network-simulator-endpoint:latest
FROM ${BASE}
COPY QuicInteropEndpoint /usr/local/bin/QuicInteropEndpoint
COPY run_endpoint.sh /run_endpoint.sh
RUN chmod +x /usr/local/bin/QuicInteropEndpoint /run_endpoint.sh
# the program is built outside the image: fail here, not in every cell, if the base cannot load
# it. Without arguments it ends with the code of a usage error.
RUN rc=0; /usr/local/bin/QuicInteropEndpoint || rc=$?; test "$rc" -eq 2
ENTRYPOINT ["/run_endpoint.sh"]
