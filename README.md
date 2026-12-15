# Rezola

A tourism booking app with a React (Vite) frontend and an Express + Supabase backend.

## Project layout

```
backend/            Express API (Supabase auth + Postgres via supabase-js)
frontend/frontend/  React 19 + Vite single-page app
supabase/           Database schema / RLS reference SQL
```

## Prerequisites

- Node.js 18.17+ (works with `node --test`; developed on Node 22)
- A Supabase project (URL + API key)

## Backend setup

```bash
cd backend
npm install
cp .env.example .env   # fill in SUPABASE_URL and SUPABASE_KEY
npm run dev            # starts on http://localhost:5000 (or $PORT)
```

Environment variables (see `backend/.env.example`):

| Variable        | Purpose                                                    |
| --------------- | ---------------------------------------------------------- |
| `SUPABASE_URL`  | Supabase project URL                                       |
| `SUPABASE_KEY`  | Supabase API key (server-side only)                        |
| `PORT`          | Port to listen on (default `5000`)                         |
| `CLIENT_ORIGIN` | Origin allowed for credentialed CORS (default `http://localhost:5173`) |
| `NODE_ENV`      | Set to `production` to mark the auth cookie `Secure`       |

Run the API tests (no live Supabase needed; network calls are not exercised):

```bash
npm test
```

## Frontend setup

```bash
cd frontend/frontend
npm install
cp .env.example .env   # optional; defaults to http://localhost:5000
npm run dev            # http://localhost:5173
npm run lint
npm run build
```

The frontend talks to the API via `VITE_API_URL` (see `src/api.js`). In dev, Vite also
proxies `/api/*` to the backend.

## Database

Apply `supabase/schema.sql` in the Supabase SQL editor (or via the CLI) before running
the app. It creates the `users`, `destinations`, `bookings`, `favorites` and `contacts`
tables with Row Level Security enabled.

> Note: the backend uses a single Supabase client with a server-side key. If you use the
> anon key, RLS policies in `supabase/schema.sql` are what isolate users' data. Never put
> the service-role key in the frontend.

## API endpoints

| Method | Path                        | Auth   | Notes                                   |
| ------ | --------------------------- | ------ | --------------------------------------- |
| POST   | `/register`                 | public | Creates auth user + profile row         |
| POST   | `/login`                    | public | Sets `sb-token` httpOnly cookie         |
| POST   | `/logout`                   | public | Clears the cookie                       |
| GET    | `/me`                       | cookie | Current user profile                    |
| GET    | `/destinations`             | public | List destinations                       |
| GET    | `/destinations/:id`         | public | Destination detail                      |
| POST   | `/bookings`                 | cookie | Server-validated booking                |
| GET    | `/bookings`                 | cookie | Current user's bookings                 |
| POST   | `/favorites`                | cookie | Add favorite                            |
| GET    | `/favorites`                | cookie | Current user's favorites                |
| DELETE | `/favorites/:destinationId` | cookie | Remove favorite                         |
| GET    | `/admin/users`              | admin  | List users (no password hashes)         |
| POST   | `/contact`                  | public | Store a contact message                 |

## CI

A GitHub Actions workflow is provided at `.github/ci.yml` (backend tests + frontend
lint/build). Move it to `.github/workflows/ci.yml` to enable it, if your GitHub
integration allows pushing workflow files.

## Known gaps

- Access tokens expire (~1 hour) before the 7-day cookie does; add refresh-token handling.
- Booking/favorite creation and destination listing exist in the API, but the UI still
  renders hardcoded hotel/destination lists in `Hotels.jsx` and `HorizontalScroll.jsx`.
- Admin edit/delete/add-destination buttons are placeholders.
- No rate limiting yet on auth/contact endpoints.
