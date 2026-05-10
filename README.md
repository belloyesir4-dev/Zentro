# Zentro Backend

This is the backend for the Zentro Flutter app.

## Requirements
- Node.js 18+ or compatible version
- MongoDB running locally or a valid MongoDB URI

## Setup
1. Open a terminal
2. Change into the backend folder:
   ```bash
   cd /Users/user/Downloads/flutter_application_2/backend
   ```
3. Install dependencies:
   ```bash
   npm install
   ```

## Run
By default, the backend starts on port `8080`.

```bash
npm start
```

If you need to use a different MongoDB instance or port, set environment variables before starting:

```bash
export MONGO_URI="mongodb://127.0.0.1:27017"
export MONGO_DB="zentro"
export PORT=8080
npm start
```

Or start with a one-line command:

```bash
MONGO_URI="mongodb://127.0.0.1:27017" MONGO_DB="zentro" PORT=8080 npm start
```

## API
- `GET /` — backend health check
- `POST /api/auth/register` — register new users
- `POST /api/auth/login` — login

The backend also creates a system account if it does not already exist.
