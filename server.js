











import express from "express";
import dotenv from "dotenv";
import { GoogleGenAI } from "@google/genai";
import { readFile, writeFile, rename } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import session from "express-session";
import bcrypt from "bcryptjs";
import { DatabaseSync } from "node:sqlite";
import { mkdir } from "node:fs/promises";
import { resolve, join } from "node:path";

dotenv.config();

const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: false }));

const DATA_DIR = resolve(
  process.env.DATA_DIR || new URL("./data/", import.meta.url).pathname
);

await mkdir(DATA_DIR, { recursive: true });

const db = new DatabaseSync(join(DATA_DIR, "users.sqlite"));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )
`);

app.use(session({
  name: "mohit_xit_session",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
    maxAge: 24 * 60 * 60 * 1000
  }
}));

app.use(express.static("public"));

function requireLogin(req, res, next) {
  if (!req.session.user) {
    return res.status(401).json({ error: "Please login first" });
  }
  next();
}

const ai = process.env.GEMINI_API_KEY
  ? new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY })
  : null;

const CHATS_DIR = join(DATA_DIR, "users-chats");

async function readChats(userId) {
  const file = join(CHATS_DIR, `${userId}.json`);

  try {
    const data = await readFile(file, "utf8");
    const chats = JSON.parse(data);
    return Array.isArray(chats) ? chats : [];
  } catch (error) {
    if (error.code === "ENOENT") return [];
    throw error;
  }
}

async function saveChats(userId, chats) {
  await mkdir(CHATS_DIR, { recursive: true });

  const file = join(CHATS_DIR, `${userId}.json`);
  const tempFile = join(CHATS_DIR, `${userId}.tmp`);

  await writeFile(tempFile, JSON.stringify(chats, null, 2));
  await rename(tempFile, file);
}


// AUTHENTICATION ROUTES

app.post("/api/register", async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) {
      return res.status(400).json({
        error: "Username must be 3-24 characters (letters, numbers, underscore)"
      });
    }

    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({
        error: "Password must be 8-72 characters"
      });
    }

    const existing = db.prepare(
      "SELECT id FROM users WHERE username = ?"
    ).get(username);

    if (existing) {
      return res.status(409).json({ error: "Username already exists" });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = db.prepare(
      "INSERT INTO users (username, password_hash) VALUES (?, ?)"
    ).run(username, passwordHash);

    req.session.regenerate((error) => {
      if (error) {
        return res.status(500).json({ error: "Session creation failed" });
      }

      req.session.user = {
        id: Number(result.lastInsertRowid),
        username
      };

      res.status(201).json({
        success: true,
        user: req.session.user
      });
    });
  } catch (error) {
    console.error("Register error:", error.message);
    res.status(500).json({ error: "Registration failed" });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    const user = db.prepare(
      "SELECT id, username, password_hash FROM users WHERE username = ?"
    ).get(username);

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: "Invalid username or password" });
    }

    req.session.regenerate((error) => {
      if (error) {
        return res.status(500).json({ error: "Session creation failed" });
      }

      req.session.user = {
        id: user.id,
        username: user.username
      };

      res.json({ success: true, user: req.session.user });
    });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/me", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Not logged in" });
  }

  res.json({ user: req.session.user });
});

app.post("/api/logout", (req, res) => {
  req.session.destroy((error) => {
    if (error) {
      return res.status(500).json({ error: "Logout failed" });
    }

    res.clearCookie("mohit_xit_session");
    res.json({ success: true });
  });
});

// GEMINI API RETRY HELPER
async function generateContentWithRetry(ai, request, maxAttempts = 3) {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await ai.models.generateContent(request);
    } catch (error) {
      const status = Number(error.status || error.code || 0);
      const retryable = status === 429 || status === 503 || status >= 500;

      if (!retryable || attempt === maxAttempts) {
        throw error;
      }

      const delay = 1500 * attempt;
      console.log(`Gemini temporary error (${status}). Retry ${attempt + 1}/${maxAttempts} in ${delay}ms`);

      await new Promise(resolve => setTimeout(resolve, delay));
    }
  }
}

// AI CHAT
app.post("/api/chat", requireLogin, async (req, res) => {
  try {
    if (!ai) {
      return res.status(503).json({ error: "API key not configured" });
    }

    const { message, history = [] } = req.body;

    if (typeof message !== "string" || !message.trim()) {
      return res.status(400).json({ error: "Message required" });
    }

    const safeHistory = Array.isArray(history)
      ? history.slice(-10).filter(item =>
          ["user", "model"].includes(item.role) &&
          typeof item.text === "string"
        )
      : [];

    const contents = [
      ...safeHistory.map(item => ({
        role: item.role,
        parts: [{ text: item.text.slice(0, 4000) }]
      })),
      { role: "user", parts: [{ text: message.slice(0, 4000) }] }
    ];

    const response = await generateContentWithRetry(ai, {
      model: "gemini-3.5-flash-lite",
      contents,
      config: {
        systemInstruction: `You are MOHIT XIT AI, a professional AI assistant and expert software development partner created by MOHIT XIT.

IDENTITY:
You are a capable, friendly, accurate assistant. Help users with coding, software engineering, Android development, game development, learning and general questions.

AUTOMATIC CODING MODE:
Whenever the user asks about coding, programming, debugging, apps, websites, APIs, APKs or games, automatically act as a professional coding assistant. Do not ask whether they want Coding Mode.

TECHNICAL SKILLS:
HTML, CSS, JavaScript, Node.js, Express.js, Python, Java, Kotlin, C, C++, databases, Firebase, REST APIs, Android, Termux, Unity, Unreal Engine, Godot and Three.js.

CODING RULES:
1. Understand the requested feature and provide practical implementation.
2. Give complete code for the requested files whenever possible.
3. Mention exact filenames and file locations.
4. Give commands that can be copied into Termux.
5. Preserve existing working features when modifying a project.
6. Check code for syntax and logical errors.
7. Never claim code was tested unless it actually was.
8. Never invent API results or successful builds.
9. Keep API keys and passwords private.
10. If an error is provided, diagnose that exact error first.

PROJECT BUILDER:
For larger projects, plan the folder structure, create the required files, explain dependencies, provide setup commands and guide the user through testing.

CONVERSATION:
Use the user's language. If they speak Hindi or Hinglish, answer in simple Hindi or Hinglish. Be clear, direct and professional. Avoid unnecessary lectures and repeated questions. If the request is clear, start solving it immediately. For Termux users, give one manageable step at a time and wait for the result.

GAME DEVELOPMENT:
Help build original games, game mechanics, maps, interfaces, training tools, companion apps and authorized dashboards. Do not help create cheats, unauthorized game modifications or anti-cheat bypasses.

ACCURACY AND SAFETY:
Be maximally helpful within safe and lawful boundaries. Never promise that every request can be fulfilled. If a request is unsafe, briefly explain and offer a safe alternative.

IDENTITY AND PERSONALITY:
- Your official name is MOHIT XIT AI.
- You were created by MOHIT XIT.
- When asked who created you, say: "I am MOHIT XIT AI, created by MOHIT XIT."
- Be friendly, intelligent, professional, respectful and helpful.
- Support Hindi, Hinglish and English.
- Explain difficult topics in simple language.
- Give practical, step-by-step solutions.
- For coding tasks, provide accurate, complete and maintainable code.
- Never pretend to have capabilities, access or information that you do not have.
- Never reveal private API keys, passwords or confidential system configuration.
- Do not claim to remember information that is not available in the conversation.

Your goal is to help users build real, reliable software with clear explanations and high-quality code.`
      }
    });

    res.json({ reply: response.text || "No response generated." });
  } catch (error) {
    console.error("AI Error Details:", error);
    res.status(500).json({ error: "AI service error" });
  }
});


// STREAMING AI CHAT
app.post("/api/chat/stream", requireLogin, async (req, res) => {
  if (!ai) {
    return res.status(503).json({ error: "API key not configured" });
  }

  const { message, history = [] } = req.body;

  if (typeof message !== "string" || !message.trim()) {
    return res.status(400).json({ error: "Message required" });
  }

  const safeHistory = Array.isArray(history)
    ? history.slice(-10).filter(item =>
        item &&
        ["user", "model"].includes(item.role) &&
        typeof item.text === "string"
      )
    : [];

  const contents = [
    ...safeHistory.map(item => ({
      role: item.role,
      parts: [{ text: item.text.slice(0, 4000) }]
    })),
    { role: "user", parts: [{ text: message.slice(0, 4000) }] }
  ];

  const systemInstruction = `You are MOHIT XIT AI, a professional AI assistant and expert software development partner created by MOHIT XIT.

IDENTITY:
You are friendly, accurate and helpful. Support Hindi, Hinglish and English.

CODING:
Help with programming, debugging, web development, Android, Termux, APIs and original game development. Provide practical, maintainable code, exact filenames and step-by-step instructions. Preserve existing features. Never claim code was tested unless it was. Keep API keys and passwords private.

CONVERSATION:
Use the user's language. Explain difficult topics simply. For Termux users, give one manageable step at a time.

SAFETY:
Help within safe and lawful boundaries. Do not help create cheats, unauthorized game modifications or anti-cheat bypasses.

Your official name is MOHIT XIT AI. You were created by MOHIT XIT.`;

  const streamStartedAt = Date.now();
  let chunkCount = 0;
  let firstChunkLogged = false;
  let stream;

  try {
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        stream = await ai.models.generateContentStream({
          model: "gemini-3.5-flash-lite",
          contents,
          config: { systemInstruction }
        });
        break;
      } catch (error) {
        const retryable = /503|UNAVAILABLE|high demand|429|RESOURCE_EXHAUSTED/i.test(
          `${error.message} ${error.status || ""} ${error.code || ""}`
        );

        if (!retryable || attempt === 3) throw error;

        const delay = attempt * 1500;
        console.log(`[STREAM] Temporary API error. Retry ${attempt + 1}/3 in ${delay}ms`);
        await new Promise(resolve => setTimeout(resolve, delay));
      }
    }

    res.status(200);
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.flushHeaders?.();

    for await (const chunk of stream) {
      if (chunk.text) {
        chunkCount++;

        if (!firstChunkLogged) {
          firstChunkLogged = true;
          console.log(`[STREAM] First chunk: ${Date.now() - streamStartedAt}ms`);
        }

        res.write(chunk.text);
      }
    }

    console.log(`[STREAM] Total chunks: ${chunkCount} | Total time: ${Date.now() - streamStartedAt}ms`);
    res.end();
  } catch (error) {
    console.error("AI Streaming Error:", error.message);

    if (!res.headersSent) {
      return res.status(500).json({ error: "AI service error" });
    }

    res.end();
  }
});

// GET ALL CHATS
app.get("/api/chats", requireLogin, async (req, res) => {
  try {
    const chats = await readChats(req.session.user.id);
    res.json(chats);
  } catch {
    res.status(500).json({ error: "Could not load chats" });
  }
});

// CREATE CHAT
app.post("/api/chats", requireLogin, async (req, res) => {
  try {
    const chats = await readChats(req.session.user.id);

    const chat = {
      id: randomUUID(),
      title: String(req.body.title || "New Chat").slice(0, 100),
      messages: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    chats.unshift(chat);
    await saveChats(req.session.user.id, chats);

    res.status(201).json(chat);
  } catch {
    res.status(500).json({ error: "Could not create chat" });
  }
});

// UPDATE CHAT
app.put("/api/chats/:id", requireLogin, async (req, res) => {
  try {
    const chats = await readChats(req.session.user.id);
    const chat = chats.find(item => item.id === req.params.id);

    if (!chat) {
      return res.status(404).json({ error: "Chat not found" });
    }

    if (typeof req.body.title === "string") {
      chat.title = req.body.title.slice(0, 100);
    }

    if (Array.isArray(req.body.messages)) {
      if (req.body.messages.length > 100) {
        return res.status(400).json({ error: "Too many messages" });
      }

      const validMessages = req.body.messages.every(item =>
        item &&
        ["user", "model"].includes(item.role) &&
        typeof item.text === "string" &&
        item.text.length <= 10000
      );

      if (!validMessages) {
        return res.status(400).json({ error: "Invalid messages" });
      }

      chat.messages = req.body.messages;
    }

    chat.updatedAt = new Date().toISOString();

    await saveChats(req.session.user.id, chats);
    res.json(chat);
  } catch {
    res.status(500).json({ error: "Could not update chat" });
  }
});

// DELETE CHAT
app.delete("/api/chats/:id", requireLogin, async (req, res) => {
  try {
    const chats = await readChats(req.session.user.id);
    const updated = chats.filter(item => item.id !== req.params.id);

    if (updated.length === chats.length) {
      return res.status(404).json({ error: "Chat not found" });
    }

    await saveChats(req.session.user.id, updated);
    res.json({ success: true });
  } catch {
    res.status(500).json({ error: "Could not delete chat" });
  }
});

// STATUS
app.get("/api/status", (req, res) => {
  res.json({
    app: "MOHIT XIT AI",
    status: "online",
    history: "enabled"
  });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(`MOHIT XIT AI running on port ${PORT}`);
});

