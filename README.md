# Snapverse

Snapverse is a full-stack social platform inspired by Instagram + Threads + Twitter.

## Features

- Email/password signup/login with email verification flow
- Google-style OAuth login endpoint
- Password reset flow
- Infinite scrolling feed ranked by following + engagement + recency
- Post creation (image/video + hashtags), likes (toggle), comments, and delete ownership checks
- Real-time notifications, likes/comments updates, 1:1 chat, and online presence via Socket.IO
- Search users, profile pages, edit profile (username validation + photo/bio)
- Follow/unfollow with instant counters
- Settings for password update + notifications toggle + logout
- API authentication, ownership checks, and rate limiting

## Tech Stack

- Node.js + Express
- SQLite (`better-sqlite3`)
- Socket.IO
- Vanilla JS mobile-first frontend SPA

## Run

```bash
npm install
npm start
```

Open: `http://localhost:3000`

## Notes

- Email verification/reset links are returned in API responses for local/dev workflows.
- Uploaded files are stored in `/uploads`.
