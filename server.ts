import express from 'express';
import path from 'path';
import crypto from 'crypto';

const app = express();
const PORT = 3000;

app.use(express.json());

// Serve static frontend files from 'frontend' folder
app.use(express.static(path.join(process.cwd(), 'frontend')));

// ==========================================
// ARITHMETIC UTILS FOR BIGINT
// ==========================================

function gcd(a: bigint, b: bigint): bigint {
  while (b !== 0n) {
    const temp = b;
    b = a % b;
    a = temp;
  }
  return a;
}

function lcm(a: bigint, b: bigint): bigint {
  if (a === 0n || b === 0n) return 0n;
  const g = gcd(a, b);
  return (a * b) / g;
}

function modInverse(a: bigint, m: bigint): bigint {
  const m0 = m;
  let y = 0n, x = 1n;
  if (m === 1n) return 0n;
  let tempA = a;
  let tempM = m;
  while (tempA > 1n) {
    const q = tempA / tempM;
    let t = tempM;
    tempM = tempA % tempM;
    tempA = t;
    t = y;
    y = x - q * y;
    x = t;
  }
  if (x < 0n) x += m0;
  return x;
}

function power(base: bigint, exp: bigint, mod: bigint): bigint {
  let res = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e % 2n === 1n) {
      res = (res * b) % mod;
    }
    e = e / 2n;
    b = (b * b) % mod;
  }
  return res;
}

function generatePrime(bits: number): bigint {
  // Use Node's built-in secure prime generator
  const primeBuffer = crypto.generatePrimeSync(bits, { safe: false });
  const hex = Buffer.from(primeBuffer).toString('hex');
  return BigInt('0x' + hex);
}

function stringToBigInt(str: string): bigint {
  const buf = Buffer.from(str, 'utf-8');
  return BigInt('0x' + buf.toString('hex'));
}

function bigIntToString(bi: bigint): string {
  let hex = bi.toString(16);
  if (hex.length % 2 !== 0) hex = '0' + hex;
  return Buffer.from(hex, 'hex').toString('utf-8');
}

function randomCoprime(n: bigint): bigint {
  while (true) {
    const bytes = crypto.randomBytes(16);
    const r = BigInt('0x' + bytes.toString('hex')) % n;
    if (r > 1n && gcd(r, n) === 1n) {
      return r;
    }
  }
}

// ==========================================
// SESSION STATE FOR HOMOMORPHIC SCRUTIN
// ==========================================

interface RSAKeyPair {
  e: bigint;
  d: bigint;
  N: bigint;
}

interface PaillierKeys {
  p: bigint;
  q: bigint;
  n: bigint;
  g: bigint;
  lambda: bigint;
  mu: bigint;
}

let activePaillier: PaillierKeys | null = null;
let voterRSAKeys: Record<number, RSAKeyPair> = {};
let ballotBox: Array<{ id: number; cipher: string; signature: string }> = [];

// ==========================================
// API ENDPOINTS
// ==========================================

// 1. RSA ENDPOINTS
app.post('/generate-rsa', (req, res) => {
  try {
    const bits = parseInt(req.body.bits, 10) || 512;
    if (![512, 1024, 2048].includes(bits)) {
      res.status(400).json({ error: 'Taille de clé invalide. Choisissez 512, 1024 ou 2048.' });
      return;
    }

    // Generate p and q
    const halfBits = Math.floor(bits / 2);
    let p = generatePrime(halfBits);
    let q = generatePrime(halfBits);
    
    while (p === q) {
      q = generatePrime(halfBits);
    }

    const N = p * q;
    const phi = (p - 1n) * (q - 1n);

    // Standard exponent
    let e = 65537n;
    while (gcd(e, phi) !== 1n) {
      e += 2n;
    }

    const d = modInverse(e, phi);

    res.json({
      p: p.toString(),
      q: q.toString(),
      N: N.toString(),
      phi: phi.toString(),
      e: e.toString(),
      d: d.toString()
    });
  } catch (err: any) {
    res.status(500).json({ error: `Erreur génération clé: ${err.message}` });
  }
});

app.post('/encrypt', (req, res) => {
  try {
    const { message, e, N } = req.body;
    if (!message || !e || !N) {
      res.status(400).json({ error: 'Paramètres manquants.' });
      return;
    }

    const mBig = stringToBigInt(message);
    const eBig = BigInt(e);
    const NBig = BigInt(N);

    if (mBig >= NBig) {
      res.status(400).json({ 
        error: 'Message trop long pour la taille de clé sélectionnée. Raccourcissez le message ou augmentez la taille de clé.' 
      });
      return;
    }

    const C = power(mBig, eBig, NBig);

    res.json({
      M: mBig.toString(),
      C: C.toString()
    });
  } catch (err: any) {
    res.status(500).json({ error: `Erreur chiffrement: ${err.message}` });
  }
});

app.post('/decrypt', (req, res) => {
  try {
    const { C, d, N } = req.body;
    if (!C || !d || !N) {
      res.status(400).json({ error: 'Paramètres manquants.' });
      return;
    }

    const cBig = BigInt(C);
    const dBig = BigInt(d);
    const NBig = BigInt(N);

    const M = power(cBig, dBig, NBig);
    const text = bigIntToString(M);

    res.json({
      M: M.toString(),
      message: text
    });
  } catch (err: any) {
    res.status(500).json({ error: `Erreur déchiffrement: ${err.message}` });
  }
});

// 2. CYCLIC ATTACK ENDPOINT
app.post('/cyclic-attack', (req, res) => {
  try {
    const { N, e, C } = req.body;
    if (!N || !e || !C) {
      res.status(400).json({ error: 'Paramètres manquants.' });
      return;
    }

    const NBig = BigInt(N);
    const eBig = BigInt(e);
    const C0 = BigInt(C);

    const iterations: Array<{ step: number; val: string }> = [];
    iterations.push({ step: 0, val: C0.toString() });

    let current = power(C0, eBig, NBig);
    let step = 1;
    const MAX_STEPS = 5000;

    iterations.push({ step: step, val: current.toString() });

    while (current !== C0 && step < MAX_STEPS) {
      current = power(current, eBig, NBig);
      step++;
      iterations.push({ step: step, val: current.toString() });
    }

    if (step >= MAX_STEPS) {
      res.status(400).json({ 
        error: `L'attaque a dépassé ${MAX_STEPS} étapes sans converger. Choisissez un plus petit module N.` 
      });
      return;
    }

    // Recovered message is the second-to-last item (step - 1)
    const recovered = BigInt(iterations[iterations.length - 2].val);

    res.json({
      cycle_length: step,
      recovered_message: recovered.toString(),
      iterations: iterations
    });
  } catch (err: any) {
    res.status(500).json({ error: `Erreur d'attaque cyclique: ${err.message}` });
  }
});

// 3. VOTE PAILLIER ENDPOINTS
app.post('/generate-paillier', (req, res) => {
  try {
    // Generate 128-bit primes for Paillier, very fast and perfect for demonstration
    let p = generatePrime(128);
    let q = generatePrime(128);
    while (p === q) {
      q = generatePrime(128);
    }

    const n = p * q;
    const n2 = n * n;
    
    // g = n + 1 is the standard and easiest generator for Paillier
    const g = n + 1n;
    const lambda = lcm(p - 1n, q - 1n);
    
    const gLambda = power(g, lambda, n2);
    // L(x) = (x - 1) / n
    const L_gLambda = (gLambda - 1n) / n;
    const mu = modInverse(L_gLambda, n);

    activePaillier = { p, q, n, g, lambda, mu };

    // Generate RSA keypairs for Voter 1, 2, and 3
    for (let i = 1; i <= 3; i++) {
      const rp = generatePrime(128);
      let rq = generatePrime(128);
      while (rp === rq) {
        rq = generatePrime(128);
      }
      const rN = rp * rq;
      const rPhi = (rp - 1n) * (rq - 1n);
      let re = 65537n;
      while (gcd(re, rPhi) !== 1n) {
        re += 2n;
      }
      const rd = modInverse(re, rPhi);
      voterRSAKeys[i] = { e: re, d: rd, N: rN };
    }

    // Reset the ballot box
    ballotBox = [];

    res.json({
      paillier: {
        p: p.toString(),
        q: q.toString(),
        n: n.toString(),
        g: g.toString(),
        lambda: lambda.toString(),
        mu: mu.toString()
      },
      voters_rsa: {
        1: { N: voterRSAKeys[1].N.toString(), e: voterRSAKeys[1].e.toString() },
        2: { N: voterRSAKeys[2].N.toString(), e: voterRSAKeys[2].e.toString() },
        3: { N: voterRSAKeys[3].N.toString(), e: voterRSAKeys[3].e.toString() }
      }
    });
  } catch (err: any) {
    res.status(500).json({ error: `Erreur d'initialisation Paillier: ${err.message}` });
  }
});

app.post('/reset-ballots', (req, res) => {
  ballotBox = [];
  res.json({ status: 'ok', message: 'Urne réinitialisée avec succès.' });
});

app.post('/encrypt-vote', (req, res) => {
  try {
    const { voter_id, vote, anonymous } = req.body;
    if (voter_id === undefined || vote === undefined) {
      res.status(400).json({ error: 'Paramètres manquants.' });
      return;
    }

    const vId = parseInt(voter_id, 10);
    const mVal = BigInt(vote); // 0 or 1

    if (!activePaillier) {
      res.status(400).json({ error: 'Système Paillier non initialisé. Veuillez générer les clés d\'abord.' });
      return;
    }

    if (![0n, 1n].includes(mVal)) {
      res.status(400).json({ error: 'Vote invalide. Doit être 0 (NON) ou 1 (OUI).' });
      return;
    }

    const { n, g } = activePaillier;
    const n2 = n * n;

    // Generate random coprime factor r
    const r = randomCoprime(n);

    // Compute cipher: C = g^m * r^n mod n2
    const term1 = power(g, mVal, n2);
    const term2 = power(r, n, n2);
    const cipher = (term1 * term2) % n2;

    let signature = "N/A";

    if (!anonymous) {
      // Sign using voter's RSA private key
      const rsaKey = voterRSAKeys[vId];
      if (!rsaKey) {
        res.status(400).json({ error: `Clé RSA de l'électeur ${vId} introuvable.` });
        return;
      }

      // We sign the Paillier ciphertext (interpreted as a bigint) using the private RSA key
      signature = power(cipher, rsaKey.d, rsaKey.N).toString();
    }

    res.json({
      voter_id: vId,
      vote: vote,
      r: r.toString(),
      cipher: cipher.toString(),
      signature: signature
    });
  } catch (err: any) {
    res.status(500).json({ error: `Erreur de vote: ${err.message}` });
  }
});

app.post('/verify-signature', (req, res) => {
  try {
    const { voter_id, cipher, signature, anonymous } = req.body;
    if (voter_id === undefined || cipher === undefined) {
      res.status(400).json({ error: 'Paramètres manquants.' });
      return;
    }

    const vId = parseInt(voter_id, 10);

    if (anonymous) {
      // En mode anonyme, pas de vérification de signature RSA
      const exists = ballotBox.some(b => b.id === vId);
      if (!exists) {
        ballotBox.push({
          id: vId,
          cipher: cipher,
          signature: "N/A (Vote Anonyme)"
        });
      }
      res.json({
        valid: true
      });
      return;
    }

    if (!signature) {
      res.status(400).json({ error: 'Signature manquante.' });
      return;
    }

    const cBig = BigInt(cipher);
    const sBig = BigInt(signature);

    const rsaKey = voterRSAKeys[vId];
    if (!rsaKey) {
      res.status(400).json({ error: `Clé RSA de l'électeur ${vId} introuvable.` });
      return;
    }

    // Verification: s^e mod N === cipher % N
    const verifiedVal = power(sBig, rsaKey.e, rsaKey.N);
    const isValid = (verifiedVal === (cBig % rsaKey.N));

    if (isValid) {
      // Check if already in urn
      const exists = ballotBox.some(b => b.id === vId);
      if (!exists) {
        ballotBox.push({
          id: vId,
          cipher: cipher,
          signature: signature
        });
      }
    }

    res.json({
      valid: isValid
    });
  } catch (err: any) {
    res.status(500).json({ error: `Erreur de vérification: ${err.message}` });
  }
});

app.get('/urn', (req, res) => {
  res.json(ballotBox);
});

app.post('/aggregate', (req, res) => {
  try {
    if (!activePaillier) {
      res.status(400).json({ error: 'Système Paillier non initialisé.' });
      return;
    }

    if (ballotBox.length < 3) {
      res.status(400).json({ error: `L'urne contient seulement ${ballotBox.length} bulletins. Il en faut 3 pour agréger.` });
      return;
    }

    const n2 = activePaillier.n * activePaillier.n;

    // Multiply all bulletins mod n2
    let C_total = 1n;
    for (const ballot of ballotBox) {
      C_total = (C_total * BigInt(ballot.cipher)) % n2;
    }

    res.json({
      C_total: C_total.toString()
    });
  } catch (err: any) {
    res.status(500).json({ error: `Erreur d'agrégation homomorphe: ${err.message}` });
  }
});

app.post('/decrypt-result', (req, res) => {
  try {
    if (!activePaillier) {
      res.status(400).json({ error: 'Système Paillier non initialisé.' });
      return;
    }

    if (ballotBox.length < 3) {
      res.status(400).json({ error: 'Les votes ne sont pas complets.' });
      return;
    }

    const { n, lambda, mu } = activePaillier;
    const n2 = n * n;

    // Recalculate C_total
    let C_total = 1n;
    for (const ballot of ballotBox) {
      C_total = (C_total * BigInt(ballot.cipher)) % n2;
    }

    // Decrypt: M = L(C_total^lambda mod n2) * mu mod n
    const u = power(C_total, lambda, n2);
    const L_u = (u - 1n) / n;
    const M = (L_u * mu) % n;

    const yesVotes = Number(M);
    const noVotes = 3 - yesVotes;

    res.json({
      M: M.toString(),
      yes: yesVotes,
      no: noVotes
    });
  } catch (err: any) {
    res.status(500).json({ error: `Erreur de décryptage du résultat: ${err.message}` });
  }
});

// Fallback to index.html for any navigation
app.get('*', (req, res) => {
  res.sendFile(path.join(process.cwd(), 'frontend', 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`[OK] Serveur Node.js actif sur http://0.0.0.0:${PORT}`);
});
