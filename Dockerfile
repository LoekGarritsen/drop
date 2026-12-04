# syntax=docker/dockerfile:1
FROM node:26-alpine
WORKDIR /app
COPY package.json server.js ./
COPY public ./public
ENV NODE_ENV=production PORT=8300 DATA_DIR=/data
VOLUME /data
EXPOSE 8300
USER node
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --start-interval=2s \
  CMD node -e "fetch('http://127.0.0.1:8300/').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server.js"]
