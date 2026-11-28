# Stage 1: Build the React app
FROM mirror.gcr.io/library/node:22-slim AS build

WORKDIR /app

COPY package*.json ./

# Configuration pour un réseau lent + augmentation de la mémoire
RUN npm config set registry https://registry.npmmirror.com && \
    npm install --no-audit --no-fund --fetch-timeout=600000

COPY . .
RUN npm run build

# Stage 2: Serve with Nginx
FROM mirror.gcr.io/library/nginx:1.27-alpine

COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
