ARG NODE_IMAGE=node:22-alpine
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.28-alpine
FROM ${NODE_IMAGE} AS build
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
RUN npm run build
FROM ${NGINX_IMAGE} AS runtime
COPY deploy/nginx.production.conf /etc/nginx/appsec-server.template
COPY deploy/nginx.runtime.conf /etc/nginx/appsec.conf
COPY --chmod=755 deploy/web-start.sh /usr/local/bin/appsec-web
ENV APPSEC_API_UPSTREAM=api:8000
ENTRYPOINT ["/usr/local/bin/appsec-web"]
COPY --from=build /web/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
STOPSIGNAL SIGQUIT
