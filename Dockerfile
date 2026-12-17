FROM node:22-alpine
WORKDIR /app
COPY . .
ENV NODE_ENV=production
ENV DB_PATH=/data/forum.db
EXPOSE 3000
CMD ["node", "--disable-warning=ExperimentalWarning", "server.js"]
