FROM golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59
WORKDIR /app
COPY main.go .
RUN go mod init shapes 2>/dev/null && CGO_ENABLED=0 go build -o /reader .
CMD ["/reader"]
