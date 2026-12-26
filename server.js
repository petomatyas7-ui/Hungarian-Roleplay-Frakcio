
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const admin = require("firebase-admin");

const app = express();
const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);
app.use(express.json({ limit: "1mb" }));

// Firebase Admin inicializálása
const privateKey = process.env.FIREBASE_PRIVATE_KEY?.replace(/\\n/g, "\n");

admin.initializeApp({
  credential: admin.credential.cert({
    projectId: process.env.FIREBASE_PROJECT_ID,
    clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
    privateKey
  })
});

const db = admin.firestore();

// Discord munkamenet
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax"
  }
}));

app.use(express.static(__dirname));

// ADMIN: Google-belépés ellenőrzése
async function verifyAdmin(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ")
      ? header.slice(7)
      : "";

    if (!token) {
      return res.status(401).json({ error: "Nincs bejelentkezve." });
    }

    const decoded = await admin.auth().verifyIdToken(token);

    if (
      !decoded.email ||
      decoded.email.toLowerCase() !==
        (process.env.ADMIN_EMAIL || "").toLowerCase() ||
      decoded.email_verified !== true
    ) {
      return res.status(403).json({ error: "Nincs admin jogosultság." });
    }

    req.adminUser = decoded;
    next();
  } catch (error) {
    console.error("Admin hitelesítési hiba:", error);
    return res.status(401).json({ error: "Érvénytelen Google-belépés." });
  }
}

// Discord bejelentkezés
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

  res.redirect("https://discord.com/oauth2/authorize?" + params);
});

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

    req.session.discordUser = {
      id: user.id,
      username: user.username,
      global_name: user.global_name || user.username
    };

    delete req.session.oauthState;
    res.redirect("/");
  } catch (error) {
    console.error("Discord hiba:", error);
    res.status(500).send("Szerverhiba!");
  }
});

// Discord felhasználó lekérdezése
app.get("/api/me", (req, res) => {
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
        error: "Előbb jelentkezz be Discorddal!"
      });
    }

    const { faction, category, description } = req.body;

    if (
      typeof faction !== "string" ||
      typeof category !== "string" ||
      typeof description !== "string" ||
      !faction.trim() ||
      !category.trim() ||
      !description.trim()
    ) {
      return res.status(400).json({
        error: "Minden mezőt tölts ki!"
      });
    }

    await db.collection("applications").add({
      discord: user.global_name,
      discordUsername: user.username,
      discordId: user.id,
      faction: faction.trim(),
      category: category.trim(),
      description: description.trim(),
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      status: "Függőben"
    });

    res.json({ success: true });
  } catch (error) {
    console.error("Pályázat mentési hiba:", error);
    res.status(500).json({
      error: "Nem sikerült elmenteni a pályázatot."
    });
  }
});

// ADMIN: Pályázatok lekérése
app.get("/api/admin/applications", verifyAdmin, async (req, res) => {
  try {
    const snapshot = await db.collection("applications")
      .orderBy("createdAt", "desc")
      .get();

    const applications = snapshot.docs.map(doc => ({
      id: doc.id,
      ...doc.data(),
      createdAt: doc.data().createdAt
        ? doc.data().createdAt.toDate().toISOString()
        : null
    }));

    res.json({ applications });
  } catch (error) {
    console.error("Admin pályázatlekérési hiba:", error);
    res.status(500).json({ error: "Nem sikerült lekérni a pályázatokat." });
  }
});

// ADMIN: Pályázat státuszának módosítása
app.patch("/api/admin/applications/:id", verifyAdmin, async (req, res) => {
  try {
    const { status } = req.body;

    if (!["Elfogadva", "Elutasítva", "Függőben"].includes(status)) {
      return res.status(400).json({ error: "Érvénytelen státusz." });
    }

    const ref = db.collection("applications").doc(req.params.id);
    const doc = await ref.get();

    if (!doc.exists) {
      return res.status(404).json({ error: "A pályázat nem található." });
    }

    await ref.update({ status });

    res.json({ success: true });
  } catch (error) {
    console.error("Státuszmódosítási hiba:", error);
    res.status(500).json({ error: "Nem sikerült módosítani a státuszt." });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log("Frakciópályázat szerver elindult!");
});
