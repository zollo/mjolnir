FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.30-alpine
# A template: at start the image fills in the DNS server from /etc/resolv.conf and the backend's
# address (a full name in Kubernetes, because nginx doesn't use search domains).
ENV MJOLNIR_BACKEND=http://backend:8000 \
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 \
    NGINX_ENVSUBST_FILTER="^(MJOLNIR_BACKEND|NGINX_LOCAL_RESOLVERS)$"
COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
# 127.0.0.1, not localhost: wget may try ::1 first, and nginx listens on IPv4 only.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --start-interval=2s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:80/ || exit 1
