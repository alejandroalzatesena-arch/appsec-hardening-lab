FROM node:20-bookworm-slim

# better-sqlite3 puede necesitar compilarse segun la arquitectura
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 make g++ \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . .

ENV NODE_ENV=development
ENV PORT=3000
EXPOSE 3000
CMD ["npm", "start"]
