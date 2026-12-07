FROM node:18-alpine AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY public ./public
COPY src ./src

# CRA reads PUBLIC_URL from the environment at build time
ARG PUBLIC_URL=/security-api
ENV PUBLIC_URL=$PUBLIC_URL
RUN npm run build


FROM nginx:alpine

COPY --from=builder /app/build /usr/share/nginx/html/security-api
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 3000

CMD ["nginx", "-g", "daemon off;"]
