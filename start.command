#!/bin/bash
# Double-click this file (Mac) to start the Online Voting System.
cd "$(dirname "$0")"

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js is not installed. Download it from https://nodejs.org (version 22.13 or newer), then try again."
  read -p "Press Enter to close..."
  exit 1
fi

if [ ! -d node_modules ]; then
  echo "First run: installing packages (needs internet, takes a minute)..."
  npm install || { read -p "Install failed. Press Enter to close..."; exit 1; }
fi

echo "Starting the Online Voting System..."
echo "Open http://localhost:3000 in your browser. Keep this window open; close it to stop."
( sleep 2; open "http://localhost:3000" ) &
npm start
read -p "Server stopped. Press Enter to close..."
