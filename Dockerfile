# Zbiralnik Toaster Security – za Synology Container Manager ali kateri koli Docker
FROM node:24-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY ui ./ui
COPY config/config.json config/rules.json ./config/
ENV NODE_ENV=production
EXPOSE 514/udp 514/tcp 8765/tcp
USER node
CMD ["node", "src/index.js"]
