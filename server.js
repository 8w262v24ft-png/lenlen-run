import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import { serializeSignDoc, rawSecp256k1PubkeyToRawAddress } from '@cosmjs/amino';
import { Secp256k1, Secp256k1Signature, sha256 } from '@cosmjs/crypto';
import { toBech32, fromBase64, toBase64, toUtf8 } from '@cosmjs/encoding';
import { DirectSecp256k1HdWallet } from '@cosmjs/proto-signing';
import { SigningStargateClient } from '@cosmjs/stargate';
import { Tendermint37Client } from '@cosmjs/tendermint-rpc';

const E = process.env;
const CHAIN_ID = E.CHAIN_ID || 'neorinth-1';
const RPC = E.RPC || 'https://rpc.neorinth.io';
const DENOM = E.DENOM || 'uneorinth', PREFIX = E.PREFIX || 'cosmos';
const FILE = E.DATA_FILE || './data.json', MAXD = +(E.MAX_DAILY || 20);
const GAS = 250000, GAS_PRICE = parseFloat(E.GAS_PRICE || '0.025');
const FEE = { amount: [{ denom: DENOM, amount: String(Math.ceil(GAS * GAS_PRICE)) }], gas: String(GAS) };
const MAXLV = 10, PER_LV = BigInt(E.REWARD_PER_LV || '50000000000000000'); // 0,05 Token bei 18 Nachkommastellen // Level n (2..10) zahlt n * 0.05 Coins, einmal pro Wallet
const db = fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE)) : { players: {} };
const save = () => fs.writeFileSync(FILE, JSON.stringify(db));

// ---------- Keplr-Signatur prüfen (ADR-36, signArbitrary) ----------
async function verifyADR36(address, message, pubKeyB64, sigB64) {
  const pub = fromBase64(pubKeyB64);
  if (toBech32(PREFIX, rawSecp256k1PubkeyToRawAddress(pub)) !== address) return false;
  const doc = { chain_id: '', account_number: '0', sequence: '0', fee: { gas: '0', amount: [] },
    msgs: [{ type: 'sign/MsgSignData', value: { signer: address, data: toBase64(toUtf8(message)) } }], memo: '' };
  return Secp256k1.verifySignature(Secp256k1Signature.fromFixedLength(fromBase64(sigB64)), sha256(serializeSignDoc(doc)), pub);
}

// ---------- Level: Stufe n braucht n*400 XP. XP pro Lauf = Meter + 5 pro Knochen ----------
function level(xp) { let lv = 1, n = 400; while (xp >= n) { xp -= n; lv++; n = lv * 400; } return { lv, cur: xp, need: n }; }
const view = p => ({ ...level(p.xp), xp: p.xp, best: p.best });

// ---------- Auszahlung ----------
let client, from;
async function pay(to, amount) {
  if (!E.MNEMONIC) throw new Error('Keine Auszahlungs-Wallet konfiguriert');
  if (!client) {
    const w = await DirectSecp256k1HdWallet.fromMnemonic(E.MNEMONIC, { prefix: PREFIX });
    from = (await w.getAccounts())[0].address;
    // connectWithSigner ruft /status ab, und dessen voting_power (1e18) sprengt die 53-Bit-Zahlen von cosmjs.
    // Darum: Verbindung ohne Status-Abfrage, Chain-ID fest setzen.
    const tm = await Tendermint37Client.connect(RPC);
    client = await SigningStargateClient.createWithSigner(tm, w);
    client.chainId = CHAIN_ID;
  }
  const r = await client.sendTokens(from, to, [{ denom: DENOM, amount }],
    FEE);
  if (r.code) throw new Error(r.rawLog);
  return r.transactionHash;
}
async function rewards(p, addr) {
  const out = [], top = Math.min(level(p.xp).lv, MAXLV);
  for (let n = 2; n <= top; n++) {
    const k = 'lv' + n;
    if (p.paid[k]) continue;
    const d = new Date().toISOString().slice(0, 10);
    if (db.day?.d !== d) db.day = { d, n: 0 };
    if (db.day.n >= MAXD) { out.push({ k, error: 'Tageslimit erreicht, versuche es morgen' }); continue; }
    p.paid[k] = true; db.day.n++; save(); // vor dem Senden markieren: kein Doppel-Payout
    try { out.push({ k, tx: await pay(addr, String(BigInt(n) * PER_LV)) }); }
    catch (e) { delete p.paid[k]; db.day.n--; out.push({ k, error: String(e.message).slice(0, 120) }); }
  }
  return out;
}

// ---------- Läufe: Server stoppt die Zeit und prüft, ob das Ergebnis möglich ist ----------
const ACT = {
  'run/start'(p) { p.run = { id: crypto.randomBytes(8).toString('hex'), t: Date.now() }; return { run: p.run.id }; },
  'run/end'(p, { run, m, bones }) {
    if (!p.run || p.run.id !== run) throw new Error('Ungültiger Lauf');
    const el = (Date.now() - p.run.t) / 1000; p.run = null;
    m = Math.floor(+m); bones = Math.floor(+bones);
    // max. Tempo im Spiel: 46 m/s, max. 12,5 Knochen/s
    if (!(m >= 0 && bones >= 0) || el > 3600 || m > el * 46 + 10 || bones > el * 12.5 + 6)
      throw new Error('Lauf nicht plausibel, keine XP');
    const before = level(p.xp).lv, gained = m + bones * 5;
    p.xp += gained; p.best = Math.max(p.best, m);
    return { gained, up: level(p.xp).lv > before };
  },
};

// ---------- API ----------
const app = express();
app.use(express.json());
app.use(express.static('public'));
const nonces = new Map(), sess = new Map();

app.get('/api/nonce', (q, r) => {
  const n = crypto.randomBytes(16).toString('hex'); nonces.set(n, Date.now() + 3e5); r.json({ nonce: n });
});
app.post('/api/login', async (q, r) => {
  try {
    const { address, pubKey, signature, nonce } = q.body;
    if (!(nonces.get(nonce) > Date.now())) throw new Error('Nonce ungültig');
    nonces.delete(nonce);
    const ok = await verifyADR36(address, 'Lenlen Login ' + nonce, pubKey, signature);
    if (!ok) throw new Error('Signatur ungültig');
    const token = crypto.randomBytes(24).toString('hex'); sess.set(token, address);
    db.players[address] ||= { xp: 0, best: 0, paid: {}, run: null }; save();
    r.json({ token, state: view(db.players[address]) });
  } catch (e) { r.status(401).json({ error: 'Login fehlgeschlagen: ' + e.message }); }
});
for (const name of Object.keys(ACT)) {
  app.post('/api/' + name, async (q, r) => {
    const addr = sess.get(q.get('x-token'));
    if (!addr) return r.status(401).json({ error: 'Bitte neu verbinden.' });
    const p = db.players[addr];
    try {
      const extra = ACT[name](p, q.body || {});
      const payouts = await rewards(p, addr); save();
      r.json({ ...extra, state: view(p), payouts });
    } catch (e) { r.status(400).json({ error: e.message }); }
  });
}
app.listen(E.PORT || 3000, () => console.log('Lenlen Run läuft'));
