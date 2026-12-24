# Use official Node.js runtime
FROM node:20-alpine

WORKDIR /app

# Copy dependency definitions
COPY package*.json ./

# Install frontend dependencies
RUN npm install

# Copy source code
COPY . .

# Expose Vite dev server port
EXPOSE 5173

# Start Vite with --host flag so Docker forwards the network traffic
CMD ["npm", "run", "dev", "--", "--host"]