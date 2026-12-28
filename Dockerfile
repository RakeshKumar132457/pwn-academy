FROM node:22-alpine

WORKDIR /app

ENV NODE_ENV=production
ENV NODE_OPTIONS="--no-warnings"
ENV HOST=0.0.0.0
ENV PORT=3000
ENV ACADEMY_DB_PATH=/data/pwnacademy.sqlite

COPY package.json package-lock.json ./
RUN npm ci

COPY . .
RUN npm run build && mkdir -p /data

VOLUME ["/data"]
EXPOSE 3000

CMD ["npm", "start"]
