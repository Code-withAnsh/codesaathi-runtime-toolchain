FROM docker.io/library/alpine@sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1
RUN --network=none --mount=type=bind,source=packages,target=/verified-apks,ro apk add --simulate --no-network --no-cache --no-scripts --repositories-file /dev/null /verified-apks/*.apk && apk add --no-network --no-cache --no-scripts --repositories-file /dev/null /verified-apks/*.apk
RUN --network=none mkdir -p /opt/runtime-evidence && find /bin /sbin /lib /usr -type f \( -perm -4000 -o -perm -2000 \) -print | sort -u > /opt/runtime-evidence/stripped-setid-paths.txt && find /bin /sbin /lib /usr -type f \( -perm -4000 -o -perm -2000 \) -exec chmod a-s {} +
COPY packages-verified.json /opt/runtime-evidence/packages-verified.json
ENV PATH=/usr/lib/jvm/java-21-openjdk/bin:/usr/bin:/bin
WORKDIR /
USER 0
CMD ["/bin/false"]
