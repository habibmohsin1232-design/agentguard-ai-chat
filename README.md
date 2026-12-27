# AgentGuard Global

AgentGuard Global is a Cloudflare Workers platform for read-only AI-agent security assessments, organization-scoped reports, and defensive AI security guidance. It uses Cloudflare Workers AI with the existing `@cf/google/gemma-4-26b-a4b-it` model. Assessment configuration is analyzed in memory; only sanitized findings and summaries are persisted.

Platform features include secure email/password accounts, D1-backed organizations and role-based access, hashed sessions and reset tokens, persistent request throttling, invitation email, auditable assessment/report workflows, and an authenticated streaming security assistant. The assistant has no tools and receives no organization records.

## Local development

Requirements: Node.js 22+, npm, Wrangler, a Cloudflare account with Workers AI enabled, and a D1 database.

1. Install exact locked dependencies: `npm ci`.
2. Create a D1 database: `npx wrangler d1 create agentguard-db`.
3. Add the returned database name and actual ID to the `d1_databases` section documented in `wrangler.jsonc`. Do not use a fabricated ID.
4. Apply migrations locally: `npx wrangler d1 migrations apply agentguard-db --local`.
5. Copy `.dev.vars.example` to `.dev.vars` and set `APP_ORIGIN` to `http://localhost:8787`. Set email variables only when testing email delivery.
6. Run `npm run dev`. Local Workers AI usage may require Cloudflare authentication and may incur account usage.

See [platform setup and operations](docs/PLATFORM_SETUP.md) for the architecture, role matrix, migration and deployment steps, email setup, and security details.

## Configuration and secrets

Public/non-secret runtime values: `APP_ORIGIN` (canonical origin), optional `PUBLIC_APP_URL` (email link base URL), and `EMAIL_FROM` (verified Resend sender). Private server-only secret: `EMAIL_API_KEY`, configured in hosted environments with `npx wrangler secret put EMAIL_API_KEY`. Never put the provider key in browser code. Without email configuration, password-reset requests return a generic message without a token; invitation requests fail safely.

The migration `migrations/0001_platform.sql` creates D1 user, organization, membership, session, reset, invitation, assessment, append-only audit, and persistent rate-limit tables. No D1 IDs or secrets are committed. The initial config intentionally has no fabricated database ID; add the actual value returned by Wrangler before local DB-backed development or deployment.

## Checks

```sh
npm test
npm run check
```

The checks do not deploy or require a live email provider. See the platform setup guide for known limitations, including no SSO/MFA or ownership-transfer flow and the static/read-only scope of assessments.

<details>
<summary>Archived Cloudflare chat template notes</summary>

The remaining text below describes the original template only and is not the current setup guide.

<!-- dash-content-start -->

## Demo

This template demonstrates how to build an AI-powered chat interface using Cloudflare Workers AI with streaming responses. It features:

- Real-time streaming of AI responses using Server-Sent Events (SSE)
- Easy customization of models and system prompts
- Support for AI Gateway integration
- Clean, responsive UI that works on mobile and desktop

## Features

- 💬 Simple and responsive chat interface
- ⚡ Server-Sent Events (SSE) for streaming responses
- 🧠 Powered by Cloudflare Workers AI LLMs
- 🛠️ Built with TypeScript and Cloudflare Workers
- 📱 Mobile-friendly design
- 🔄 Maintains chat history on the client
- 🔎 Built-in Observability logging
<!-- dash-content-end -->

## Getting Started

### Prerequisites

- [Node.js](https://nodejs.org/) (v18 or newer)
- [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/install-and-update/)
- A Cloudflare account with Workers AI access

### Installation

1. Clone this repository:

   ```bash
   git clone https://github.com/cloudflare/templates.git
   cd templates/llm-chat-app
   ```

2. Install dependencies:

   ```bash
   npm install
   ```

3. Generate Worker type definitions:
   ```bash
   npm run cf-typegen
   ```

### Development

Start a local development server:

```bash
npm run dev
```

This will start a local server at http://localhost:8787.

Note: Using Workers AI accesses your Cloudflare account even during local development, which will incur usage charges.

### Deployment

Deploy to Cloudflare Workers:

```bash
npm run deploy
```

### Monitor

View real-time logs associated with any deployed Worker:

```bash
npm wrangler tail
```

## Project Structure

```
/
├── public/             # Static assets
│   ├── index.html      # Chat UI HTML
│   └── chat.js         # Chat UI frontend script
├── src/
│   ├── index.ts        # Main Worker entry point
│   └── types.ts        # TypeScript type definitions
├── test/               # Test files
├── wrangler.jsonc      # Cloudflare Worker configuration
├── tsconfig.json       # TypeScript configuration
└── README.md           # This documentation
```

## How It Works

### Backend

The backend is built with Cloudflare Workers and uses the Workers AI platform to generate responses. The main components are:

1. **API Endpoint** (`/api/chat`): Accepts POST requests with chat messages and streams responses
2. **Streaming**: Uses Server-Sent Events (SSE) for real-time streaming of AI responses
3. **Workers AI Binding**: Connects to Cloudflare's AI service via the Workers AI binding

### Frontend

The frontend is a simple HTML/CSS/JavaScript application that:

1. Presents a chat interface
2. Sends user messages to the API
3. Processes streaming responses in real-time
4. Maintains chat history on the client side

## Customization

### Changing the Model

To use a different AI model, update the `MODEL_ID` constant in `src/index.ts`. You can find available models in the [Cloudflare Workers AI documentation](https://developers.cloudflare.com/workers-ai/models/).

### Using AI Gateway

The template includes commented code for AI Gateway integration, which provides additional capabilities like rate limiting, caching, and analytics.

To enable AI Gateway:

1. [Create an AI Gateway](https://dash.cloudflare.com/?to=/:account/ai/ai-gateway) in your Cloudflare dashboard
2. Uncomment the gateway configuration in `src/index.ts`
3. Replace `YOUR_GATEWAY_ID` with your actual AI Gateway ID
4. Configure other gateway options as needed:
   - `skipCache`: Set to `true` to bypass gateway caching
   - `cacheTtl`: Set the cache time-to-live in seconds

Learn more about [AI Gateway](https://developers.cloudflare.com/ai-gateway/).

### Modifying the System Prompt

The default system prompt can be changed by updating the `SYSTEM_PROMPT` constant in `src/index.ts`.

### Styling

The UI styling is contained in the `<style>` section of `public/index.html`. You can modify the CSS variables at the top to quickly change the color scheme.

## Resources

- [Cloudflare Workers Documentation](https://developers.cloudflare.com/workers/)
- [Cloudflare Workers AI Documentation](https://developers.cloudflare.com/workers-ai/)
- [Workers AI Models](https://developers.cloudflare.com/workers-ai/models/)

</details>
