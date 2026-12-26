
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const admin = require("firebase-admin");

const app = express();
const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);
app.use(express.json({ limit: "30kb" }));

// Firebase kapcsolat
if (!admin.apps.length) {
  const privateKey = process.env.FIREBASE_PRIVATE_KEY
    .replace(/\\n/g, "\n");

  admin.initializeApp({
    credential: admin.credential.cert({
      projectId: process.env.FIREBASE_PROJECT_ID,
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
      privateKey: privateKey
    })
  });
}

const db = admin.firestore();

// Munkamenet
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: true,
    sameSite: "lax"
  }
}));

app.use(express.static(__dirname));

// Discord belépés
app.get("/auth/discord", (req, res) => {
  const state = crypto.randomBytes(24).toString("hex");
  req.session.oauthState = state;

  const params = new URLSearchParams({
    client_id: process.env.DISCORD_CLIENT_ID,
    redirect_uri: process.env.DISCORD_REDIRECT_URI,
    response_type: "code",
    scope: "identify",
    state
  });

  res.redirect(
    "https://discord.com/oauth2/authorize?" + params
  );
});

// Discord visszairányítás
app.get("/auth/discord/callback", async (req, res) => {
  const { code, state } = req.query;

  if (!code || state !== req.session.oauthState) {
    return res.status(400).send("Hibás bejelentkezési kérés!");
  }

  try {
    const tokenResponse = await fetch(
      "https://discord.com/api/oauth2/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          client_id: process.env.DISCORD_CLIENT_ID,
          client_secret: process.env.DISCORD_CLIENT_SECRET,
          grant_type: "authorization_code",
          code,
          redirect_uri: process.env.DISCORD_REDIRECT_URI
        })
      }
    );

    const token = await tokenResponse.json();

    if (!token.access_token) {
      return res.status(400).send("Discord hitelesítési hiba!");
    }

    const userResponse = await fetch(
      "https://discord.com/api/users/@me",
      {
        headers: {
          Authorization: `Bearer ${token.access_token}`
        }
      }
    );

    const user = await userResponse.json();

    if (!user.id || !user.username) {
      return res.status(400).send("Nem sikerült lekérni a Discord-fiókot!");
    }

    req.session.discordUser = {
      id: user.id,
      username: user.username,
      global_name: user.global_name || user.username
    };

    delete req.session.oauthState;

    res.redirect("/");
  } catch (error) {
    console.error("Discord hiba:", error);
    res.status(500).send("Szerverhiba a Discord-belépés során!");
  }
});

// Bejelentkezés ellenőrzése
app.get("/api/me", (req, res) => {
  res.set("Cache-Control", "no-store");

  res.json({
    loggedIn: !!req.session.discordUser,
    user: req.session.discordUser || null
  });
});

// Pályázat beküldése
app.post("/api/applications", async (req, res) => {
  try {
    const user = req.session.discordUser;

    if (!user) {
      return res.status(401).json({
        success: false,
        message: "Először jelentkezz be Discorddal!"
      });
    }

    const { faction, category, description } = req.body;

    if (
      typeof faction !== "string" ||
      typeof category !== "string" ||
      typeof description !== "string" ||
      !faction.trim() ||
      !description.trim() ||
      !["Legális", "Illegális", "Egyéb"].includes(category)
    ) {
      return res.status(400).json({
        success: false,
        message: "Kérlek, tölts ki minden mezőt helyesen!"
      });
    }

    if (faction.length > 100 || description.length > 10000) {
      return res.status(400).json({
        success: false,
        message: "Túl hosszú a beküldött szöveg!"
      });
    }

    await db.collection("applications").add({
      discord: user.global_name,
      discordUsername: user.username,
      discordId: user.id,
      faction: faction.trim(),
      category,
      description: description.trim(),
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      status: "Függőben"
    });

    res.json({
      success: true,
      message: "A pályázat sikeresen elmentve!"
    });

  } catch (error) {
    console.error("Pályázat mentési hiba:", error);

    res.status(500).json({
      success: false,
      message: "Nem sikerült elmenteni a pályázatot."
    });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log("Frakciópályázat szerver elindult!");
});
