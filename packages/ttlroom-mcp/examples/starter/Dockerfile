ARG NODE_IMAGE
FROM ${NODE_IMAGE}
WORKDIR /opt/ttlroom
COPY dist/cli.mjs ./cli.mjs
COPY LICENSE ./LICENSE
RUN mkdir -p /data && chown 10001:10001 /data && chmod 0700 /data
USER 10001:10001
ENTRYPOINT ["node", "/opt/ttlroom/cli.mjs", "public-host"]
CMD ["run", "--dir", "/data/profile", "--selector", "builtin:faq"]
