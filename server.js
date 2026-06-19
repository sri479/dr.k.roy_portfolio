require('dotenv').config();
const express = require('express');
const session = require('express-session');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware to parse incoming JSON payloads
app.use(express.json());

// Set up secure server-side session management
app.use(session({
    secret: process.env.SESSION_SECRET || 'fallback-random-string-edge-case',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true, // Safeguards against XSS attacks reading session IDs
        secure: false,  // Set to true if running on production HTTPS
        maxAge: 24 * 60 * 60 * 1000 // Session expires naturally in 24 hours
    }
}));

// Helper function to check if the user is authenticated
function requireAuthentication(req, res, next) {
    if (req.session && req.session.isAuthenticated) {
        return next();
    }
    // Block intruders and redirect them to the login gate
    res.redirect('/login.html');
}

/* =========================================================================
   🔒 SECURITY WALL: BLOCK UNPROTECTED PRIVATE FILES
   ========================================================================= */

// Express evaluates routes sequentially. By protecting admin.html BEFORE 
// serving the public directory, we prevent unauthorized access to it.
app.get('/admin.html', requireAuthentication, (req, res) => {
    res.sendFile(path.join(__dirname, 'admin.html'));
});

// Serve everything inside the public folder (index.html, login.html, assets) to the world
app.use(express.static(path.join(__dirname, 'public')));


/* =========================================================================
   ⚙️ CORE API ENDPOINTS (DATA & AUTHENTICATION)
   ========================================================================= */

// Public Read Route: Used by both index.html and admin.html to display portfolio data
app.get('/api/data', (req, res) => {
    const dataPath = path.join(__dirname, 'data.json');
    
    fs.readFile(dataPath, 'utf8', (err, jsonString) => {
        if (err) {
            console.error("Database file read runtime exception:", err);
            return res.status(500).send("Error fetching profile registry.");
        }
        res.type('json').send(jsonString);
    });
});

// Secure Login Verification Route
app.post('/api/login', (req, res) => {
    const { password } = req.body;
    const MASTER_PASSWORD = process.env.ADMIN_PASSWORD;

    if (!MASTER_PASSWORD) {
        console.error("CRITICAL: ADMIN_PASSWORD variable is completely missing from your .env configuration file.");
        return res.status(500).send("Internal server security misconfiguration.");
    }

    if (password === MASTER_PASSWORD) {
        // Issue secure passport flag to current session
        req.session.isAuthenticated = true;
        return res.sendStatus(200);
    } else {
        return res.status(401).send("Incorrect administrator password.");
    }
});

// Secure Write Route: Saves edits from admin.html directly back into data.json
app.post('/api/save', requireAuthentication, (req, res) => {
    const dataPath = path.join(__dirname, 'data.json');
    const updatedData = JSON.stringify(req.body, null, 2); // Format with clean spacing

    fs.writeFile(dataPath, updatedData, 'utf8', (err) => {
        if (err) {
            console.error("Database write write-stream failure:", err);
            return res.status(500).send("Transactional sync failure writing to disk.");
        }
        console.log("Database file successfully updated via CMS panel entry.");
        res.sendStatus(200);
    });
});

// Catch-all route to redirect broken URLs safely back to home page
app.get('*any', (req, res) => {
    res.redirect('/index.html');
});

/* =========================================================================
   🚀 ENGINE IGNITION
   ========================================================================= */
app.listen(PORT, () => {
    console.log(`===================================================`);
    console.log(`🚀 Server successfully deployed at: http://localhost:${PORT}`);
    console.log(`🔒 Secure your environment keys inside your local .env file`);
    console.log(`===================================================`);
});