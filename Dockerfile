FROM node:22-alpine
WORKDIR /app
COPY package*.json .npmrc ./
RUN npm ci --omit=dev --ignore-scripts
COPY src ./src
COPY public ./public
COPY examples ./examples
ENV NODE_ENV=production
EXPOSE 4317
USER node
# Production default: only the real Primus attestor is trusted.
CMD ["node", "src/cli.js", "serve", "--host", "0.0.0.0", "--strict"]