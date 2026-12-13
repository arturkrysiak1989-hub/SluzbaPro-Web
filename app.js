(() => {
  'use strict';

  const MONTHS_PL = [
    'Styczeń','Luty','Marzec','Kwiecień','Maj','Czerwiec',
    'Lipiec','Sierpień','Wrzesień','Październik','Listopad','Grudzień'
  ];

  const LEAVE_TYPES = {
    NONE: { label: '— Brak —', badge: '', color: '#64748b' },
    VACATION_CURRENT: { label: 'Urlop wypoczynkowy bieżący', badge: 'Urlop', color: '#16a34a' },
    VACATION_CARRYOVER: { label: 'Urlop wypoczynkowy zaległy', badge: 'Zaległy', color: '#15803d' },
    VACATION_ADDITIONAL: { label: 'Urlop dodatkowy (staż / wiek)', badge: 'Dodatk.', color: '#0d9488' },
    VACATION_ON_DEMAND: { label: 'Urlop na żądanie (UŻ)', badge: 'UŻ', color: '#059669' },
    OVERTIME_DAY_OFF: { label: 'Dzień wolny za nadgodziny', badge: 'Odbiór', color: '#65a30d' },
    CHILDCARE: { label: 'Opieka nad dzieckiem (art. 188)', badge: 'Opieka', color: '#0284c7' },
    SPECIAL_OCCASIONAL: { label: 'Urlop okolicznościowy', badge: 'Okolicz.', color: '#6366f1' },
    REWARD_LEAVE: { label: 'Urlop nagrodowy', badge: 'Nagrod.', color: '#8b5cf6' },
    BLOOD_DONATION: { label: 'Krwiodawstwo (HDK)', badge: 'HDK', color: '#e11d48' },
    SICK_80: { label: 'Zwolnienie lekarskie L4 (80%)', badge: 'L4 80%', color: '#ea580c' },
    SICK_100: { label: 'Zwolnienie lekarskie L4 (100%)', badge: 'L4 100%', color: '#dc2626' },
    DELEGATION: { label: 'Delegacja służbowa', badge: 'Deleg.', color: '#0369a1' }
  };

  const DEFAULT_TEMPLATES = [
    { id: 's_7_15', name: '7-15', startMinutes: 420, endMinutes: 900, durationMinutes: 480, colorHex: 0xFF2196F3 },
    { id: 's_730_1530', name: '7:30-15:30', startMinutes: 450, endMinutes: 930, durationMinutes: 480, colorHex: 0xFF1E88E5 },
    { id: 's_6_14', name: '6-14', startMinutes: 360, endMinutes: 840, durationMinutes: 480, colorHex: 0xFF0284C7 },
    { id: 's_5_13', name: '5-13', startMinutes: 300, endMinutes: 780, durationMinutes: 480, colorHex: 0xFF0369A1 },
    { id: 's_12_20', name: '12-20', startMinutes: 720, endMinutes: 1200, durationMinutes: 480, colorHex: 0xFFD946EF },
    { id: 's_14_22', name: '14-22', startMinutes: 840, endMinutes: 1320, durationMinutes: 480, colorHex: 0xFF9333EA },
    { id: 's_22_6', name: '22-6', startMinutes: 1320, endMinutes: 360, durationMinutes: 480, colorHex: 0xFF312E81 },
    { id: 's_12_day', name: '12h Dzień', startMinutes: 420, endMinutes: 1140, durationMinutes: 720, colorHex: 0xFF0F766E },
    { id: 's_12_night', name: '12h Noc', startMinutes: 1140, endMinutes: 420, durationMinutes: 720, colorHex: 0xFF1E1B4B },
    { id: 's_24h', name: '24h', startMinutes: 480, endMinutes: 480, durationMinutes: 1440, colorHex: 0xFFB45309 }
  ];

  // ---------- CRYPTO E2EE (100% zgodne bajt-w-bajt z Android SluzbaCrypto!) ----------
  const te = new TextEncoder();
  const td = new TextDecoder();

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function bytesToB64(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function normalizePasswordNfkc(raw) {
    return String(raw || '').normalize('NFKC');
  }

  async function deriveAesKey(normalizedPassword, saltBytes, iterations) {
    const passBytes = te.encode(normalizedPassword);
    try {
      const baseKey = await crypto.subtle.importKey('raw', passBytes, 'PBKDF2', false, ['deriveKey']);
      return await crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    } finally {
      passBytes.fill(0);
    }
  }

  async function encryptBackupWithPassword(plainJson, password) {
    const normPass = normalizePasswordNfkc(password);
    if (!normPass || normPass.length < 4) throw new Error('Hasło Sejfu musi mieć co najmniej 4 znaki.');
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const iterations = 600000;
    const key = await deriveAesKey(normPass, salt, iterations);
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, te.encode(plainJson));
    return JSON.stringify({
      format: 'SLUZBAPRO_ENC_BACKUP_V1',
      kdf: 'PBKDF2WithHmacSHA256',
      iterations,
      salt: bytesToB64(salt),
      iv: bytesToB64(iv),
      data: bytesToB64(new Uint8Array(cipherBuf))
    }, null, 2);
  }

  async function decryptBackupWithPassword(envelopeText, password) {
    const normPass = normalizePasswordNfkc(password);
    const root = JSON.parse(envelopeText.replace(/^\uFEFF/, ''));
    if (root.format !== 'SLUZBAPRO_ENC_BACKUP_V1') throw new Error('Nieprawidłowy format zaszyfrowanej kopii.');
    const kdf = root.kdf || 'PBKDF2WithHmacSHA256';
    if (kdf !== 'PBKDF2WithHmacSHA256') throw new Error('Nieobsługiwany algorytm KDF kopii zapasowej.');
    const iterations = Number(root.iterations != null ? root.iterations : 120000);
    if (!Number.isInteger(iterations) || iterations < 1000 || iterations > 1000000) {
      throw new Error(`Nieobsługiwana liczba iteracji KDF kopii zapasowej: ${iterations}`);
    }
    const salt = b64ToBytes(root.salt);
    const iv = b64ToBytes(root.iv);
    const data = b64ToBytes(root.data);
    if (salt.length < 8 || salt.length > 64) throw new Error('Nieprawidłowa długość soli kryptograficznej.');
    if (iv.length !== 12) throw new Error('Nieprawidłowa długość wektora IV (wymagane 12 bajtów GCM).');
    if (data.length <= 16) throw new Error('Uszkodzony blok zaszyfrowanych danych.');
    const key = await deriveAesKey(normPass, salt, iterations);
    try {
      const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, data);
      return td.decode(plainBuf);
    } catch {
      throw new Error('Nieprawidłowe hasło Sejfu lub uszkodzony plik.');
    }
  }

  function bytesToB64Url(bytes) {
    return bytesToB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }
  function b64UrlToBytes(str) {
    const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
    return b64ToBytes(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
  }

  // Jedno hasło Zero-Knowledge V2 (`SP2_`, 600 000 iteracji OWASP + NFKC, min. 10 znaków — #5)
  async function deriveSinglePasswordKeysV2(email, masterPassword) {
    const normalizedEmail = normalizePasswordNfkc(email).trim().toLowerCase();
    const normPass = normalizePasswordNfkc(masterPassword);
    if (normPass.length < 10) throw new Error('Hasło nowego konta musi mieć co najmniej 10 znaków.');
    const salt = te.encode(`sluzbapro:v2:master:${normalizedEmail}`);
    const passBytes = te.encode(normPass);
    let masterBytes = null;
    try {
      const baseKey = await crypto.subtle.importKey('raw', passBytes, 'PBKDF2', false, ['deriveBits']);
      const masterBits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
        baseKey,
        256
      );
      masterBytes = new Uint8Array(masterBits);
      const hmacKey = await crypto.subtle.importKey('raw', masterBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const authMac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, te.encode('supabase-auth-v2')));
      const vaultMac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, te.encode('vault-e2ee-v2')));
      return {
        authPassword: 'SP2_' + bytesToB64Url(authMac),
        vaultPassphrase: bytesToB64Url(vaultMac),
        version: 2
      };
    } finally {
      passBytes.fill(0);
      if (masterBytes) masterBytes.fill(0);
    }
  }

  // Jedno hasło Zero-Knowledge V1 (`SP1_`, 120k — kompatybilność wsteczna dla istniejących kont)
  async function deriveSinglePasswordKeys(email, masterPassword) {
    const normalizedEmail = normalizePasswordNfkc(email).trim().toLowerCase();
    const normPass = normalizePasswordNfkc(masterPassword);
    if (normPass.length < 6) throw new Error('Hasło starszego konta musi mieć co najmniej 6 znaków.');
    const salt = te.encode(`sluzbapro:v1:master:${normalizedEmail}`);
    const passBytes = te.encode(normPass);
    let masterBytes = null;
    try {
      const baseKey = await crypto.subtle.importKey('raw', passBytes, 'PBKDF2', false, ['deriveBits']);
      const masterBits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' },
        baseKey,
        256
      );
      masterBytes = new Uint8Array(masterBits);
      const hmacKey = await crypto.subtle.importKey('raw', masterBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const authMac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, te.encode('supabase-auth-v1')));
      const vaultMac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, te.encode('vault-e2ee-v1')));
      return {
        authPassword: 'SP1_' + bytesToB64Url(authMac),
        vaultPassphrase: bytesToB64Url(vaultMac),
        version: 1
      };
    } finally {
      passBytes.fill(0);
      if (masterBytes) masterBytes.fill(0);
    }
  }

  // OAuth 2.0 PKCE S256 (RFC 7636)
  async function generatePkcePair() {
    const verifierBytes = crypto.getRandomValues(new Uint8Array(32));
    const verifier = bytesToB64Url(verifierBytes);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(verifier)));
    const challenge = bytesToB64Url(digest);
    return { verifier, challenge };
  }

  // Parowanie QR v3: Efemeryczny ECDH P-256 + HKDF-SHA256 z wiązaniem obu kluczy (#8) +
  // kryptograficzny 6-cyfrowy kod SAS wyliczony ze wspólnego sekretu ECDH (#4)!
  async function decryptQrEcdhHandoffPayload(envelopeJson, channelId, pcPubB64Url, pcPrivateKey) {
    const cleanChannel = String(channelId).trim();
    const cleanPcPub = String(pcPubB64Url).trim();
    const root = JSON.parse(envelopeJson);
    if (Number(root.v) !== 3) throw new Error('Wymagana aktualizacja aplikacji Android do v2.9.0 (QR ECDH v3).');
    const phonePubB64Url = String(root.epk || '').trim();
    const epkRaw = b64UrlToBytes(phonePubB64Url);
    const iv = b64UrlToBytes(root.iv);
    const data = b64UrlToBytes(root.data);
    if (epkRaw.length !== 65 || epkRaw[0] !== 0x04) throw new Error('Nieprawidłowy klucz publiczny ECDH telefonu.');
    if (iv.length !== 12) throw new Error('Nieprawidłowy wektor IV pakietu QR.');
    if (data.length <= 16) throw new Error('Uszkodzony pakiet QR.');

    const phonePubKey = await crypto.subtle.importKey(
      'raw',
      epkRaw,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
    const sharedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: phonePubKey },
      pcPrivateKey,
      256
    );
    const sharedBytes = new Uint8Array(sharedBits);
    const contextBinding = `${cleanChannel}:${cleanPcPub}:${phonePubB64Url}`;

    try {
      // 1) Kryptograficzny kod SAS ze wspólnego sekretu ECDH + obu kluczy publicznych (#4)
      const sasHmacKey = await crypto.subtle.importKey('raw', sharedBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const sasMac = new Uint8Array(
        await crypto.subtle.sign('HMAC', sasHmacKey, te.encode(`sluzbapro-qr-sas-v3:${contextBinding}`))
      );
      const sasNum = (((sasMac[0] & 0x7F) << 24) | (sasMac[1] << 16) | (sasMac[2] << 8) | sasMac[3]) >>> 0;
      const sasSix = String(sasNum % 1000000).padStart(6, '0');
      const sessionSasCode = `${sasSix.slice(0, 3)}-${sasSix.slice(3, 6)}`;

      // 2) Klucz AES-256-GCM z HKDF-SHA256 wiążący channelId + pcPub + phonePub (#8)
      const hkdfBase = await crypto.subtle.importKey('raw', sharedBytes, 'HKDF', false, ['deriveKey']);
      const aesKey = await crypto.subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: te.encode(cleanChannel),
          info: te.encode(`sluzbapro-qr-ecdh-v3:${contextBinding}`)
        },
        hkdfBase,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
      );
      const plainBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: te.encode(contextBinding), tagLength: 128 },
        aesKey,
        data
      );
      return { plainText: td.decode(plainBuf), sessionSasCode };
    } finally {
      sharedBytes.fill(0);
    }
  }

  // ---------- GENERATOR KODU QR (ISO/IEC 18004 Wersja 6-L, 41x41, 2 bloki 68+18, pojemność 134 B, 100% lokalny Pure-JS) ----------
  function generateQrSvg(text) {
    const bytes = te.encode(text);
    if (bytes.length > 134) throw new Error('Za długi tekst dla kodu QR V6-L (max 134 B).');
    const N = 41;
    const DATA_CW = 136;
    const BLOCKS = 2;
    const BLOCK_DATA_CW = 68;
    const EC_CW = 18;

    // 1) Zakoduj strumień bitów (Tryb Byte 0100 + długość 8 bitów + dane + terminator + padding)
    const bits = [];
    const pushBits = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1); };
    pushBits(0b0100, 4);
    pushBits(bytes.length, 8);
    for (const b of bytes) pushBits(b, 8);
    pushBits(0, Math.min(4, DATA_CW * 8 - bits.length));
    while (bits.length % 8 !== 0) bits.push(0);
    const dataCw = [];
    for (let i = 0; i < bits.length; i += 8) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
      dataCw.push(v);
    }
    const pads = [0xEC, 0x11];
    let pIdx = 0;
    while (dataCw.length < DATA_CW) dataCw.push(pads[pIdx++ & 1]);

    // 2) Reed-Solomon GF(256), poly 0x11D, 2 bloki po 68 bajtów danych + 18 bajtów korekcji błędów
    const gfExp = new Uint8Array(512);
    const gfLog = new Uint8Array(256);
    let x = 1;
    for (let i = 0; i < 255; i++) {
      gfExp[i] = x;
      gfLog[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11D;
    }
    for (let i = 255; i < 512; i++) gfExp[i] = gfExp[i - 255];
    const gfMul = (a, b) => (a === 0 || b === 0) ? 0 : gfExp[gfLog[a] + gfLog[b]];

    let gen = [1];
    for (let i = 0; i < EC_CW; i++) {
      const next = new Array(gen.length + 1).fill(0);
      const factor = gfExp[i];
      for (let j = 0; j < gen.length; j++) {
        next[j] ^= gen[j];
        next[j + 1] ^= gfMul(gen[j], factor);
      }
      gen = next;
    }

    const computeRsBlock = (blockData) => {
      const rem = new Uint8Array(EC_CW);
      for (const cw of blockData) {
        const factor = cw ^ rem[0];
        for (let i = 0; i < EC_CW - 1; i++) rem[i] = rem[i + 1] ^ gfMul(gen[i + 1], factor);
        rem[EC_CW - 1] = gfMul(gen[EC_CW], factor);
      }
      return rem;
    };

    const dataBlocks = [];
    const ecBlocks = [];
    for (let b = 0; b < BLOCKS; b++) {
      const blk = dataCw.slice(b * BLOCK_DATA_CW, (b + 1) * BLOCK_DATA_CW);
      dataBlocks.push(blk);
      ecBlocks.push(computeRsBlock(blk));
    }

    // Przeplot (Interleaving ISO/IEC 18004 §7.6)
    const allCw = [];
    for (let i = 0; i < BLOCK_DATA_CW; i++) {
      for (let b = 0; b < BLOCKS; b++) allCw.push(dataBlocks[b][i]);
    }
    for (let i = 0; i < EC_CW; i++) {
      for (let b = 0; b < BLOCKS; b++) allCw.push(ecBlocks[b][i]);
    }

    const allBits = [];
    for (const cw of allCw) for (let i = 7; i >= 0; i--) allBits.push((cw >> i) & 1);
    for (let i = 0; i < 7; i++) allBits.push(0); // 7 remainder bits dla Wersji 6

    // 3) Zbuduj matrycę wzorców funkcyjnych
    const mod = Array.from({ length: N }, () => new Int8Array(N)); // 0=białe, 1=czarne
    const isFunc = Array.from({ length: N }, () => new Uint8Array(N));
    const setFunc = (r, c, dark) => {
      if (r >= 0 && r < N && c >= 0 && c < N) {
        mod[r][c] = dark ? 1 : 0;
        isFunc[r][c] = 1;
      }
    };
    const drawFinder = (r0, c0) => {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
          setFunc(r0 + dr, c0 + dc, dist !== 2 && dist !== 4);
        }
      }
    };
    drawFinder(0, 0);
    drawFinder(0, N - 7);
    drawFinder(N - 7, 0);
    // Wzorzec wyrównania Wersji 6: (34, 34)
    for (let dr = -2; dr <= 2; dr++) {
      for (let dc = -2; dc <= 2; dc++) {
        setFunc(34 + dr, 34 + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
      }
    }
    // Timing patterns
    for (let i = 8; i < N - 8; i++) {
      setFunc(6, i, (i & 1) === 0);
      setFunc(i, 6, (i & 1) === 0);
    }
    // Zarezerwuj format info + dark module
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) { setFunc(8, i, false); setFunc(i, 8, false); }
    }
    for (let i = N - 8; i < N; i++) { setFunc(8, i, false); setFunc(i, 8, false); }
    setFunc(N - 8, 8, true);

    // 4) Wpisz bity danych zygzakiem (prawo -> lewo, góra/dół)
    let bIdx = 0;
    let upward = true;
    for (let right = N - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let step = 0; step < N; step++) {
        const r = upward ? (N - 1 - step) : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = right - dx;
          if (!isFunc[r][c]) {
            mod[r][c] = bIdx < allBits.length ? allBits[bIdx++] : 0;
          }
        }
      }
      upward = !upward;
    }

    // 5) Wybierz najlepszą z 8 masek + zapisz BCH format info (EC Level L = 01)
    const maskCond = [
      (r, c) => ((r + c) % 2) === 0,
      (r, c) => (r % 2) === 0,
      (r, c) => (c % 3) === 0,
      (r, c) => ((r + c) % 3) === 0,
      (r, c) => ((Math.floor(r / 2) + Math.floor(c / 3)) % 2) === 0,
      (r, c) => (((r * c) % 2) + ((r * c) % 3)) === 0,
      (r, c) => ((((r * c) % 2) + ((r * c) % 3)) % 2) === 0,
      (r, c) => ((((r + c) % 2) + ((r * c) % 3)) % 2) === 0
    ];

    const writeFormat = (grid, mask) => {
      const data5 = (0b01 << 3) | mask;
      let rem10 = data5;
      for (let i = 0; i < 10; i++) rem10 = (rem10 << 1) ^ (((rem10 >> 9) & 1) * 0x537);
      const fmt = ((data5 << 10) | rem10) ^ 0x5412;
      for (let i = 0; i <= 5; i++) grid[8][i] = (fmt >> (14 - i)) & 1;
      grid[8][7] = (fmt >> 8) & 1;
      grid[8][8] = (fmt >> 7) & 1;
      grid[7][8] = (fmt >> 6) & 1;
      for (let i = 9; i < 15; i++) grid[14 - i][8] = (fmt >> (14 - i)) & 1;
      for (let i = 0; i < 8; i++) grid[8][N - 1 - i] = (fmt >> i) & 1;
      for (let i = 8; i < 15; i++) grid[N - 15 + i][8] = (fmt >> i) & 1;
      grid[N - 8][8] = 1;
    };

    const penalty = (g) => {
      let score = 0;
      for (let r = 0; r < N; r++) {
        let runH = 1, runV = 1;
        for (let c = 1; c < N; c++) {
          if (g[r][c] === g[r][c - 1]) { runH++; if (runH === 5) score += 3; else if (runH > 5) score += 1; } else runH = 1;
          if (g[c][r] === g[c - 1][r]) { runV++; if (runV === 5) score += 3; else if (runV > 5) score += 1; } else runV = 1;
        }
      }
      for (let r = 0; r < N - 1; r++) {
        for (let c = 0; c < N - 1; c++) {
          const v = g[r][c];
          if (v === g[r][c + 1] && v === g[r + 1][c] && v === g[r + 1][c + 1]) score += 3;
        }
      }
      return score;
    };

    let bestGrid = null;
    let bestScore = Infinity;
    for (let m = 0; m < 8; m++) {
      const g = mod.map((row, r) => {
        const copy = new Int8Array(row);
        for (let c = 0; c < N; c++) if (!isFunc[r][c] && maskCond[m](r, c)) copy[c] ^= 1;
        return copy;
      });
      writeFormat(g, m);
      const sc = penalty(g);
      if (sc < bestScore) { bestScore = sc; bestGrid = g; }
    }

    const quiet = 4;
    const total = N + quiet * 2;
    let rects = '';
    for (let r = 0; r < N; r++) {
      for (let c = 0; c < N; c++) {
        if (bestGrid[r][c]) rects += `<rect x="${c + quiet}" y="${r + quiet}" width="1" height="1"/>`;
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="220" height="220" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#ffffff"/><g fill="#0b1220">${rects}</g></svg>`;
  }

  // ---------- SUPABASE REST + AUTH CLIENT (Zero-Knowledge + Domyślny serwer SłużbaPro) ----------
  const DEFAULT_SUPABASE_URL = 'https://svklemqiotceumicwxjp.supabase.co';
  const DEFAULT_SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InN2a2xlbXFpb3RjZXVtaWN3eGpwIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTYzNTIzNTksImV4cCI6MjExMTkyODM1OX0.jwRDXGWfVMs7Ru6DaQcxhZzE4ip3v2Rk5oEFdU0OJjk';

  function effectiveSupabaseUrl(rawUrl) {
    const clean = String(rawUrl || '').trim();
    return normalizeSupabaseUrl(clean || DEFAULT_SUPABASE_URL);
  }

  function effectiveSupabaseKey(rawKey) {
    const clean = String(rawKey || '').replace(/\s+/g, '');
    return clean || DEFAULT_SUPABASE_ANON_KEY;
  }

  function isDisallowedPrivateOrLocalHost(hostname) {
    const h = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
    if (!h || h.startsWith('[') || h.includes(':')) return true;
    const blockedSuffixes = [
      '.localhost', '.local', '.internal', '.home.arpa',
      '.nip.io', '.sslip.io', '.xip.io', '.localtest.me', '.lvh.me'
    ];
    if (h === 'localhost' || blockedSuffixes.some(s => h.endsWith(s))) return true;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
    return false;
  }

  function normalizeSupabaseUrl(rawUrl) {
    let clean = String(rawUrl || '').trim();
    if (!clean) return DEFAULT_SUPABASE_URL;
    if (/^http:\/\//i.test(clean)) throw new Error('Adres Supabase musi używać szyfrowanego połączenia https://');
    if (!clean.includes('://')) clean = 'https://' + clean;
    if (!/^https:\/\//i.test(clean)) throw new Error('Adres Supabase musi zaczynać się od https://');
    const dashMatch = clean.match(/^https:\/\/(?:app\.)?supabase\.com\/dashboard\/project\/([a-z0-9]{10,40})(?:\/.*)?$/i);
    if (dashMatch) return `https://${dashMatch[1].toLowerCase()}.supabase.co`;
    let parsed;
    try { parsed = new URL(clean); } catch { throw new Error('Nieprawidłowy adres URL projektu Supabase.'); }
    if (!parsed.hostname || !parsed.hostname.includes('.')) throw new Error('Brak poprawnej nazwy hosta w adresie Supabase.');
    if (parsed.port && parsed.port !== '443') throw new Error('Dozwolony jest wyłącznie standardowy port HTTPS (443).');
    if (isDisallowedPrivateOrLocalHost(parsed.hostname)) throw new Error('Odrzucono adres wewnętrzny, prywatny IP lub domenę rebinding (ochrona SSRF).');
    return `https://${parsed.hostname.toLowerCase()}`;
  }

  async function safeFetch(url, options) {
    try {
      const merged = Object.assign({ redirect: 'error', credentials: 'omit' }, options || {});
      return await fetch(url, merged);
    } catch (err) {
      throw new Error('Brak połączenia z serwerem (Failed to fetch) — sprawdź internet, AdBlock/Brave Shields lub zaporę sieci służbowej.');
    }
  }

  async function supabaseExchangePkceCode(url, anonKey, authCode, codeVerifier) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    const resp = await safeFetch(`${base}/auth/v1/token?grant_type=pkce`, {
      method: 'POST',
      headers: { apikey: key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ auth_code: String(authCode || '').trim(), code_verifier: String(codeVerifier || '').trim() })
    });
    if (!resp.ok) throw new Error(`Weryfikacja logowania Google (PKCE) nie powiodła się (${resp.status}).`);
    const root = await resp.json();
    return {
      accessToken: root.access_token,
      refreshToken: root.refresh_token || '',
      userId: root.user.id,
      email: root.user.email || '',
      obtainedAt: Date.now()
    };
  }

  async function supabaseSignUp(url, anonKey, email, authPassword) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    const resp = await safeFetch(`${base}/auth/v1/signup`, {
      method: 'POST',
      headers: { apikey: key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: email.trim(), password: authPassword })
    });
    const text = await resp.text();
    if (!resp.ok) {
      let msg = '';
      try { const j = JSON.parse(text); msg = j.msg || j.error_description || j.message || ''; } catch {}
      if (/already registered/i.test(msg)) msg = 'Konto z tym adresem e-mail już istnieje — kliknij „Zaloguj się”.';
      throw new Error(`Rejestracja nie powiodła się (${resp.status}): ${msg || 'sprawdź dane'}`);
    }
    const root = JSON.parse(text);
    if (root.access_token && root.user) {
      return {
        emailConfirmationRequired: false,
        session: {
          accessToken: root.access_token,
          refreshToken: root.refresh_token || '',
          userId: root.user.id,
          email: root.user.email || email.trim(),
          obtainedAt: Date.now()
        }
      };
    }
    return { emailConfirmationRequired: true, session: null };
  }

  async function supabaseFetchUser(url, anonKey, accessToken, refreshToken = '') {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    const resp = await safeFetch(`${base}/auth/v1/user`, {
      headers: { apikey: key, Authorization: `Bearer ${accessToken}` }
    });
    if (!resp.ok) throw new Error(`Nie udało się zweryfikować sesji konta (${resp.status})`);
    const user = await resp.json();
    return {
      accessToken,
      refreshToken,
      userId: user.id,
      email: user.email || '',
      obtainedAt: Date.now()
    };
  }

  async function supabaseUpdateAuthPassword(url, anonKey, session, newAuthPassword) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    if (!newAuthPassword || !newAuthPassword.startsWith('SP2_') || newAuthPassword.length < 20) {
      throw new Error('Nieprawidłowy format weryfikatora SP2.');
    }
    const resp = await safeFetch(`${base}/auth/v1/user`, {
      method: 'PUT',
      headers: {
        apikey: key,
        Authorization: `Bearer ${session.accessToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ password: newAuthPassword })
    });
    if (!resp.ok) {
      throw new Error(`Nie udało się zaktualizować konta do SP2 (${resp.status}).`);
    }
  }

  async function supabaseCreateQrChannel(url, anonKey, channelId) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    // Utwardzony RPC v2.7.0+ (zero bezpośredniego dostępu do tabeli — ochrona przed enumeracją i DoS)
    const rpcResp = await safeFetch(`${base}/rest/v1/rpc/create_qr_handoff`, {
      method: 'POST',
      headers: { apikey: key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ p_channel_id: channelId })
    });
    if (rpcResp.ok) return;
    // Zgodność wsteczna tylko gdy serwer ma jeszcze starszą wersję schematu SQL (404 RPC)
    if (rpcResp.status === 404) {
      const legacyResp = await safeFetch(`${base}/rest/v1/sluzbapro_qr_handoff`, {
        method: 'POST',
        headers: { apikey: key, 'Content-Type': 'application/json', Prefer: 'return=minimal' },
        body: JSON.stringify({ channel_id: channelId, encrypted_session: null })
      });
      if (legacyResp.ok) return;
    }
    throw new Error(`Nie można utworzyć kanału QR (${rpcResp.status}). Uruchom zaktualizowany supabase_schema.sql w Supabase SQL Editor.`);
  }

  async function supabasePollQrChannel(url, anonKey, channelId) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    // Atomowe burn-after-reading RPC (zwraca i natychmiast kasuje rekord w jednej transakcji!)
    const rpcResp = await safeFetch(`${base}/rest/v1/rpc/claim_qr_handoff`, {
      method: 'POST',
      headers: { apikey: key, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ p_channel_id: channelId })
    });
    if (rpcResp.ok) {
      const payload = await rpcResp.json();
      return payload ? { encrypted_session: payload, alreadyClaimed: true } : null;
    }
    if (rpcResp.status === 404) {
      const resp = await safeFetch(
        `${base}/rest/v1/sluzbapro_qr_handoff?channel_id=eq.${encodeURIComponent(channelId)}&select=encrypted_session,expires_at&limit=1`,
        { headers: { apikey: key, Accept: 'application/json' } }
      );
      if (!resp.ok) return null;
      const rows = await resp.json();
      return rows.length > 0 ? rows[0] : null;
    }
    return null;
  }

  async function supabaseDeleteQrChannel(url, anonKey, channelId) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    try {
      const rpcResp = await fetch(`${base}/rest/v1/rpc/cancel_qr_handoff`, {
        method: 'POST',
        redirect: 'error',
        credentials: 'omit',
        headers: { apikey: key, 'Content-Type': 'application/json' },
        body: JSON.stringify({ p_channel_id: channelId })
      });
      if (!rpcResp.ok && rpcResp.status === 404) {
        await fetch(`${base}/rest/v1/sluzbapro_qr_handoff?channel_id=eq.${encodeURIComponent(channelId)}`, {
          method: 'DELETE',
          redirect: 'error',
          credentials: 'omit',
          headers: { apikey: key }
        });
      }
    } catch {}
  }

  async function supabaseSignIn(url, anonKey, email, password) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    const resp = await safeFetch(`${base}/auth/v1/token?grant_type=password`, {
      method: 'POST',
      headers: { apikey: key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: email.trim(), password })
    });
    const text = await resp.text();
    if (!resp.ok) {
      let msg = '';
      try { const j = JSON.parse(text); msg = j.error_description || j.msg || j.message || ''; } catch {}
      if (/Invalid login credentials/i.test(msg)) msg = 'Nieprawidłowy e-mail lub hasło.';
      else if (/Email not confirmed/i.test(msg)) msg = 'Konto nie jest potwierdzone — sprawdź skrzynkę e-mail.';
      else if (/Invalid API key/i.test(msg) || resp.status === 401) msg = 'Nieprawidłowy klucz API Supabase.';
      throw new Error(`Logowanie nie powiodło się (${resp.status}): ${msg || 'sprawdź dane logowania'}`);
    }
    const root = JSON.parse(text);
    return {
      accessToken: root.access_token,
      refreshToken: root.refresh_token || '',
      userId: root.user.id,
      email: root.user.email || email.trim(),
      obtainedAt: Date.now()
    };
  }

  async function supabaseRefreshSession(url, anonKey, refreshToken) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    const resp = await safeFetch(`${base}/auth/v1/token?grant_type=refresh_token`, {
      method: 'POST',
      headers: { apikey: key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken })
    });
    if (!resp.ok) throw new Error(`Odświeżenie sesji nie powiodło się (${resp.status})`);
    const root = await resp.json();
    return {
      accessToken: root.access_token,
      refreshToken: root.refresh_token || refreshToken,
      userId: root.user.id,
      email: root.user.email || '',
      obtainedAt: Date.now()
    };
  }

  async function supabaseFetchMeta(url, anonKey, session) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    const resp = await safeFetch(
      `${base}/rest/v1/sluzbapro_vault?user_id=eq.${encodeURIComponent(session.userId)}&select=updated_at,revision&limit=1`,
      {
        headers: {
          apikey: key,
          Authorization: `Bearer ${session.accessToken}`,
          Accept: 'application/json'
        }
      }
    );
    if (!resp.ok) throw new Error(`Błąd sprawdzania rewizji (${resp.status})`);
    const rows = await resp.json();
    return rows.length > 0 ? rows[0] : null;
  }

  async function supabasePullVault(url, anonKey, session) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    const resp = await safeFetch(
      `${base}/rest/v1/sluzbapro_vault?user_id=eq.${encodeURIComponent(session.userId)}&select=encrypted_payload,updated_at,revision&limit=1`,
      {
        headers: {
          apikey: key,
          Authorization: `Bearer ${session.accessToken}`,
          Accept: 'application/json'
        }
      }
    );
    if (!resp.ok) throw new Error(`Błąd pobierania sejfu (${resp.status})`);
    const rows = await resp.json();
    return rows.length > 0 ? rows[0] : null;
  }

  async function supabasePushVault(url, anonKey, session, encryptedPayload, nextRevision, expectedRevision = Math.max(0, nextRevision - 1)) {
    const base = effectiveSupabaseUrl(url);
    const key = effectiveSupabaseKey(anonKey);
    const nowIso = new Date().toISOString();
    // Atomowy CAS po stronie serwera (rpc/push_vault_cas — eliminuje lost-update i manipulację rewizją, #5)
    const casResp = await safeFetch(`${base}/rest/v1/rpc/push_vault_cas`, {
      method: 'POST',
      headers: {
        apikey: key,
        Authorization: `Bearer ${session.accessToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        p_encrypted_payload: encryptedPayload,
        p_expected_revision: expectedRevision
      })
    });
    if (casResp.ok) {
      const serverRev = Number(await casResp.json());
      if (!Number.isFinite(serverRev) || serverRev < 0) {
        const err = new Error('Wykryto równoczesną zmianę z innego urządzenia — kliknij Synchronizuj, aby scalić.');
        err.isCasConflict = true;
        throw err;
      }
      return { revision: serverRev, updated_at: nowIso };
    }
    // Zgodność wsteczna tylko przed aktualizacją schematu SQL (404 RPC)
    if (casResp.status === 404) {
      const resp = await safeFetch(`${base}/rest/v1/sluzbapro_vault?on_conflict=user_id`, {
        method: 'POST',
        headers: {
          apikey: key,
          Authorization: `Bearer ${session.accessToken}`,
          'Content-Type': 'application/json',
          Prefer: 'resolution=merge-duplicates,return=minimal'
        },
        body: JSON.stringify({
          user_id: session.userId,
          encrypted_payload: encryptedPayload,
          updated_at: nowIso,
          revision: nextRevision
        })
      });
      if (!resp.ok) throw new Error(`Błąd zapisu sejfu (${resp.status})`);
      return { revision: nextRevision, updated_at: nowIso };
    }
    throw new Error(`Błąd zapisu sejfu CAS (${casResp.status})`);
  }

  // ---------- LOGIKA USTAWY O POLICJI & ŚWIĘTA ----------
  function easterSunday(year) {
    const a = year % 19, b = Math.floor(year / 100), c = year % 100;
    const d = Math.floor(b / 4), e = b % 4, f = Math.floor((b + 8) / 25);
    const g = Math.floor((b - f + 1) / 3);
    const h = (19 * a + b - d - g + 15) % 30;
    const i = Math.floor(c / 4), k = c % 4;
    const l = (32 + 2 * e + 2 * i - h - k) % 7;
    const m = Math.floor((a + 11 * h + 22 * l) / 451);
    const month = Math.floor((h + l - 7 * m + 114) / 31);
    const day = ((h + l - 7 * m + 114) % 31) + 1;
    return new Date(year, month - 1, day);
  }

  function isoDate(d) {
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  }

  function addDays(d, n) {
    const c = new Date(d.getFullYear(), d.getMonth(), d.getDate() + n);
    return c;
  }

  function polishHolidays(year) {
    const map = {};
    const put = (m, d, name) => { map[`${year}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`] = name; };
    put(1, 1, 'Nowy Rok');
    put(1, 6, 'Trzech Króli');
    put(5, 1, 'Święto Pracy');
    put(5, 3, 'Konstytucji 3 Maja');
    put(8, 15, 'Wniebowzięcie NMP');
    put(11, 1, 'Wszystkich Świętych');
    put(11, 11, 'Święto Niepodległości');
    if (year >= 2025) put(12, 24, 'Wigilia');
    put(12, 25, 'Boże Narodzenie I');
    put(12, 26, 'Boże Narodzenie II');
    const easter = easterSunday(year);
    map[isoDate(easter)] = 'Wielkanoc';
    map[isoDate(addDays(easter, 1))] = 'Poniedziałek Wielk.';
    map[isoDate(addDays(easter, 49))] = 'Zielone Świątki';
    map[isoDate(addDays(easter, 60))] = 'Boże Ciało';
    return map;
  }

  function fmtHours(mins, signed = false) {
    const sign = mins < 0 ? '-' : (signed && mins > 0 ? '+' : '');
    const abs = Math.abs(mins);
    const h = Math.floor(abs / 60);
    const m = abs % 60;
    return m === 0 ? `${sign}${h}h` : `${sign}${h}h ${m}m`;
  }

  function fmtClock(min) {
    const safe = ((min % 1440) + 1440) % 1440;
    return `${String(Math.floor(safe / 60)).padStart(2, '0')}:${String(safe % 60).padStart(2, '0')}`;
  }

  function fmtClockPref(min) {
    const use24 = !appDb || appDb.settings.use24HourClock !== false;
    const safe = ((min % 1440) + 1440) % 1440;
    const h24 = Math.floor(safe / 60);
    const m = safe % 60;
    if (use24) return `${String(h24).padStart(2, '0')}:${String(m).padStart(2, '0')}`;
    const suf = h24 < 12 ? 'AM' : 'PM';
    const h12 = h24 === 0 ? 12 : (h24 > 12 ? h24 - 12 : h24);
    return `${h12}:${String(m).padStart(2, '0')} ${suf}`;
  }

  function fmtDisplayDate(iso, patternOverride) {
    const raw = String(iso || '');
    if (!/^\d{4}-\d{2}-\d{2}/.test(raw)) return escapeHtml(raw);
    const y = raw.slice(0, 4), m = raw.slice(5, 7), d = raw.slice(8, 10);
    const pat = patternOverride || (appDb && appDb.settings && appDb.settings.dateFormatPattern) || 'dd-MM-yyyy';
    if (pat === 'dd.MM.yyyy') return `${d}.${m}.${y}`;
    if (pat === 'yyyy-MM-dd') return `${y}-${m}-${d}`;
    return `${d}-${m}-${y}`;
  }

  function applyAccentColor(hexVal) {
    const css = typeof hexVal === 'number' ? argbToCss(hexVal) : (hexVal || '#38bdf8');
    document.documentElement.style.setProperty('--primary', css);
  }

  function argbToCss(hexNum) {
    if (typeof hexNum === 'string' && /^#[0-9a-fA-F]{6}$/.test(hexNum.trim())) return hexNum.trim();
    const n = (Number.isFinite(Number(hexNum)) ? Number(hexNum) : 0xFF2196F3) & 0xFFFFFF;
    return '#' + n.toString(16).padStart(6, '0');
  }

  function fmtPln(v) {
    return `${Number(v || 0).toFixed(2).replace('.', ',')} zł`;
  }

  function additionalLeaveRecommendation(years, age) {
    let byYears = 0;
    if (years >= 25) byYears = 13;
    else if (years >= 20) byYears = 9;
    else if (years >= 15) byYears = 5;
    let byAge = 0;
    if (years >= 10) {
      if (age >= 55) byAge = 13;
      else if (age >= 45) byAge = 9;
      else if (age >= 40) byAge = 5;
    }
    return Math.max(byYears, byAge);
  }

  // ---------- STAN APLIKACJI (WYŁĄCZNIE W PAMIĘCI RAM!) ----------
  let appDb = null; // { schemaVersion, settings, templates, entriesMap, deadlines, rotations }
  let activeYear = new Date().getFullYear();
  let activeMonth = new Date().getMonth(); // 0..11
  let editingDateIso = null;
  let cloudCtx = null; // { url, anonKey, session, vaultPass, revision } — ZERO zapisu haseł!

  const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
  function safeNum(v, fallback) {
    const n = Number(v);
    return Number.isFinite(n) ? n : fallback;
  }

  function normalizeDb(raw) {
    const src = (raw && typeof raw === 'object') ? raw : {};
    const rs = (src.settings && typeof src.settings === 'object') ? src.settings : {};
    const settings = {
      dailyNormHours: safeNum(rs.dailyNormHours, 8),
      serviceYears: safeNum(rs.serviceYears, 5),
      officerAge: safeNum(rs.officerAge, 35),
      baseVacationDays: safeNum(rs.baseVacationDays, 26),
      carryoverVacationDays: safeNum(rs.carryoverVacationDays, 0),
      additionalVacationManualOverride: rs.additionalVacationManualOverride == null ? null : safeNum(rs.additionalVacationManualOverride, 0),
      openingOvertimeMinutes: safeNum(rs.openingOvertimeMinutes, 0),
      monthlySalaryBrutto: safeNum(rs.monthlySalaryBrutto, 6500),
      manualHourlyRate: rs.manualHourlyRate == null ? null : safeNum(rs.manualHourlyRate, 0),
      darkTheme: rs.darkTheme !== false,
      dateFormatPattern: ['dd-MM-yyyy', 'dd.MM.yyyy', 'yyyy-MM-dd'].includes(rs.dateFormatPattern) ? rs.dateFormatPattern : 'dd-MM-yyyy',
      use24HourClock: rs.use24HourClock !== false,
      weekStartsOnSunday: Boolean(rs.weekStartsOnSunday),
      accentColorHex: safeNum(rs.accentColorHex, 0xFF38BDF8),
      showHolidayNamesInCells: rs.showHolidayNamesInCells !== false,
      calendarShiftDisplayMode: safeNum(rs.calendarShiftDisplayMode, 0),
      calendarExtraDisplayMode: safeNum(rs.calendarExtraDisplayMode, 0),
      calendarShowNotes: rs.calendarShowNotes !== false,
      calendarOtherMonthsMode: rs.calendarOtherMonthsMode == null ? 1 : safeNum(rs.calendarOtherMonthsMode, 1),
      holidayColorHex: safeNum(rs.holidayColorHex, 0xFFF87171),
      todayIndicatorStyle: safeNum(rs.todayIndicatorStyle, 0)
    };

    const MAX_ENTRIES = 20000;
    const MAX_TEMPLATES = 200;
    const MAX_DEADLINES = 2000;
    const MAX_ROTATIONS = 200;
    const MAX_TEXT_LEN = 1000;
    const MAX_TITLE_LEN = 120;
    const cleanText = (v, maxLen = MAX_TITLE_LEN) => String(v == null ? '' : v).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, ' ').trim().slice(0, maxLen);

    const rawTemplates = Array.isArray(src.templates) ? src.templates.slice(0, MAX_TEMPLATES) : [];
    const templates = rawTemplates
      .filter(t => t && typeof t === 'object' && typeof t.id === 'string' && typeof t.name === 'string')
      .map(t => ({
        id: cleanText(t.id, 64),
        name: cleanText(t.name, 64),
        startMinutes: Math.max(0, Math.min(1439, Math.round(safeNum(t.startMinutes, 420)))),
        endMinutes: Math.max(0, Math.min(1439, Math.round(safeNum(t.endMinutes, 900)))),
        durationMinutes: Math.max(15, Math.min(1440, Math.round(safeNum(t.durationMinutes, 480)))),
        colorHex: safeNum(t.colorHex, 0xFF2196F3),
        isCustom: Boolean(t.isCustom)
      }))
      .filter(t => t.id && t.name);
    const safeTemplates = templates.length > 0 ? templates : DEFAULT_TEMPLATES.slice();

    // Object.create(null) + ścisła walidacja YYYY-MM-DD eliminuje prototype pollution (__proto__, constructor)
    const entriesMap = Object.create(null);
    const arr = (Array.isArray(src.entries) ? src.entries : Object.values(src.entries || {})).slice(0, MAX_ENTRIES);
    for (const e of arr) {
      if (e && typeof e === 'object' && typeof e.dateIso === 'string' && ISO_DATE_RE.test(e.dateIso)) {
        entriesMap[e.dateIso] = {
          dateIso: e.dateIso,
          shiftTemplateId: typeof e.shiftTemplateId === 'string' ? cleanText(e.shiftTemplateId, 64) : null,
          customShiftTitle: typeof e.customShiftTitle === 'string' ? cleanText(e.customShiftTitle, 64) : '',
          customShiftStartMinutes: e.customShiftStartMinutes == null ? null : Math.max(0, Math.min(1439, safeNum(e.customShiftStartMinutes, 0))),
          customShiftEndMinutes: e.customShiftEndMinutes == null ? null : Math.max(0, Math.min(1439, safeNum(e.customShiftEndMinutes, 0))),
          customShiftDurationMinutes: e.customShiftDurationMinutes == null ? null : Math.max(0, Math.min(1440, safeNum(e.customShiftDurationMinutes, 0))),
          customShiftColorHex: e.customShiftColorHex == null ? null : safeNum(e.customShiftColorHex, 0xFF0284C7),
          leaveType: (typeof e.leaveType === 'string' && Object.prototype.hasOwnProperty.call(LEAVE_TYPES, e.leaveType)) ? e.leaveType : 'NONE',
          overtimeEarnedMinutes: Math.max(0, Math.min(2880, safeNum(e.overtimeEarnedMinutes, 0))),
          overtimeTakenMinutes: Math.max(0, Math.min(2880, safeNum(e.overtimeTakenMinutes, 0))),
          overtimePaidMinutes: Math.max(0, Math.min(2880, safeNum(e.overtimePaidMinutes, 0))),
          note: typeof e.note === 'string' ? cleanText(e.note, MAX_TEXT_LEN) : ''
        };
      }
    }

    const ALLOWED_DL_CATEGORIES = new Set(['MEDICAL', 'PHYSICAL_TEST', 'SHOOTING', 'UNIFORM', 'TRAINING', 'OTHER']);
    const deadlines = (Array.isArray(src.deadlines) ? src.deadlines.slice(0, MAX_DEADLINES) : [])
      .filter(dl => dl && typeof dl === 'object' && typeof dl.dueDateIso === 'string' && ISO_DATE_RE.test(dl.dueDateIso))
      .map((dl, idx) => ({
        id: cleanText(dl.id, 64) || `dl_${idx}_${dl.dueDateIso}`,
        title: cleanText(dl.title, MAX_TITLE_LEN) || 'Termin',
        category: (typeof dl.category === 'string' && ALLOWED_DL_CATEGORIES.has(dl.category)) ? dl.category : 'OTHER',
        dueDateIso: dl.dueDateIso,
        notes: cleanText(dl.notes, MAX_TEXT_LEN),
        completed: Boolean(dl.completed)
      }));

    const rotations = (Array.isArray(src.rotations) ? src.rotations.slice(0, MAX_ROTATIONS) : [])
      .filter(r => r && typeof r === 'object' && typeof r.name === 'string' && Array.isArray(r.patternTemplateIds))
      .map((r, idx) => ({
        id: cleanText(r.id, 64) || `rot_${idx}`,
        name: cleanText(r.name, 64) || 'Rotacja',
        patternTemplateIds: r.patternTemplateIds.slice(0, 62).map(id => (id == null ? null : cleanText(id, 64)))
      }));

    return {
      schemaVersion: safeNum(src.schemaVersion, 1),
      settings,
      templates: safeTemplates,
      entriesMap,
      deadlines,
      rotations
    };
  }

  function serializeDbToAndroidJson(db) {
    const entries = Object.values(db.entriesMap)
      .filter(e => e.shiftTemplateId || e.customShiftTitle || (e.leaveType && e.leaveType !== 'NONE') || e.overtimeEarnedMinutes > 0 || e.overtimeTakenMinutes > 0 || e.overtimePaidMinutes > 0 || (e.note && e.note.trim()))
      .sort((a, b) => a.dateIso.localeCompare(b.dateIso));
    return JSON.stringify({
      schemaVersion: db.schemaVersion || 1,
      settings: db.settings,
      templates: db.templates,
      entries,
      deadlines: db.deadlines,
      rotations: db.rotations
    }, null, 2);
  }

  function effectiveTakenMin(e, normH) {
    if (e.leaveType === 'OVERTIME_DAY_OFF') {
      return e.overtimeTakenMinutes > 0 ? e.overtimeTakenMinutes : Math.round(normH * 60);
    }
    return e.overtimeTakenMinutes || 0;
  }

  function globalOvertimeBalanceMin(db) {
    const normH = db.settings.dailyNormHours || 8;
    let total = db.settings.openingOvertimeMinutes || 0;
    for (const e of Object.values(db.entriesMap)) {
      total += (e.overtimeEarnedMinutes || 0) - effectiveTakenMin(e, normH) - (e.overtimePaidMinutes || 0);
    }
    return total;
  }

  function hourlyRatePln(settings) {
    if (settings.manualHourlyRate && settings.manualHourlyRate > 0) return settings.manualHourlyRate;
    return (settings.monthlySalaryBrutto || 6500) / 172.0;
  }

  function calcMonthNormMin(year, monthIdx, normH) {
    const holidays = polishHolidays(year);
    const daysInMonth = new Date(year, monthIdx + 1, 0).getDate();
    let workDays = 0;
    let satHolidays = 0;
    for (let day = 1; day <= daysInMonth; day++) {
      const d = new Date(year, monthIdx, day);
      const dow = d.getDay(); // 0 Sun .. 6 Sat
      const iso = isoDate(d);
      const isHol = Boolean(holidays[iso]);
      if (dow >= 1 && dow <= 5 && !isHol) workDays++;
      if (dow === 6 && isHol) satHolidays++;
    }
    return Math.max(0, workDays - satHolidays) * Math.round(normH * 60);
  }

  const FULL_DAY_NORM_REDUCING_LEAVES = new Set([
    'VACATION_CURRENT', 'VACATION_CARRYOVER', 'VACATION_ADDITIONAL', 'VACATION_ON_DEMAND',
    'CHILDCARE', 'SPECIAL_OCCASIONAL', 'REWARD_LEAVE', 'BLOOD_DONATION', 'SICK_80', 'SICK_100'
  ]);

  function calcMonthAbsenceReductionMin(year, monthIdx, normH, entriesMap) {
    const holidays = polishHolidays(year);
    const pfx = `${year}-${String(monthIdx + 1).padStart(2, '0')}-`;
    const dailyMin = Math.round(normH * 60);
    let reduction = 0;
    for (const e of Object.values(entriesMap || {})) {
      if (!e.dateIso || !e.dateIso.startsWith(pfx)) continue;
      const d = new Date(e.dateIso + 'T00:00:00');
      const dow = d.getDay();
      if (dow === 0 || dow === 6 || holidays[e.dateIso]) continue;
      if (FULL_DAY_NORM_REDUCING_LEAVES.has(e.leaveType)) {
        reduction += dailyMin;
      } else if (e.leaveType === 'OVERTIME_DAY_OFF') {
        reduction += Math.min(dailyMin, effectiveTakenMin(e, normH));
      } else if (e.overtimeTakenMinutes > 0) {
        reduction += Math.min(dailyMin, e.overtimeTakenMinutes);
      }
    }
    return reduction;
  }

  // ---------- UI POMOCNICY ----------
  const $ = id => document.getElementById(id);

  function showToast(elId, msg, kind = '') {
    const el = $(elId);
    if (!msg) { el.classList.add('hidden'); return; }
    el.textContent = msg;
    el.className = `status-toast ${kind}`;
    el.classList.remove('hidden');
  }

  function setTheme(dark) {
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    if (appDb) appDb.settings.darkTheme = dark;
  }

  function toggleTheme() {
    const isDark = document.documentElement.getAttribute('data-theme') !== 'light';
    setTheme(!isDark);
  }

  let autoSyncTimer = null;
  let autoPushTimer = null;
  let syncInProgress = false;
  let hasUnsyncedWebChanges = false;
  let lastSyncedEntriesJson = null;

  function formatSyncClock(d = new Date()) {
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }

  function updateSyncBadge(text, colorVar = 'var(--text-muted)') {
    const el = $('syncBadge');
    el.textContent = text;
    el.style.color = colorVar;
  }

  function snapshotEntriesMap(map) {
    const out = {};
    for (const [k, v] of Object.entries(map || {})) out[k] = JSON.stringify(v);
    return out;
  }

  function mergeEntriesThreeWayWeb(baseSnap, localMap, cloudMap) {
    const allDates = new Set([
      ...Object.keys(localMap || {}),
      ...Object.keys(cloudMap || {}),
      ...Object.keys(baseSnap || {})
    ]);
    const merged = {};
    for (const d of allDates) {
      const bStr = baseSnap ? (baseSnap[d] || null) : null;
      const lObj = localMap[d] || null;
      const cObj = cloudMap[d] || null;
      const lStr = lObj ? JSON.stringify(lObj) : null;
      const cStr = cObj ? JSON.stringify(cObj) : null;
      let chosen = null;
      if (lStr === cStr) chosen = lObj;
      else if (!baseSnap) chosen = lObj || cObj;
      else if (lStr === bStr) chosen = cObj;
      else if (cStr === bStr) chosen = lObj;
      else chosen = lObj || cObj;
      if (chosen) merged[d] = chosen;
    }
    return merged;
  }

  function enterApp(db, modeLabel) {
    appDb = normalizeDb(db);
    setTheme(appDb.settings.darkTheme !== false);
    const now = new Date();
    activeYear = now.getFullYear();
    activeMonth = now.getMonth();

    $('authView').classList.add('hidden');
    $('appView').classList.remove('hidden');
    updateSyncBadge(modeLabel, cloudCtx ? 'var(--green)' : 'var(--text-muted)');
    $('cloudSyncNowBtn').classList.toggle('hidden', !cloudCtx);
    showToast('appToast', '');
    hasUnsyncedWebChanges = false;
    lastSyncedEntriesJson = cloudCtx ? snapshotEntriesMap(appDb.entriesMap) : null;
    renderAll();
    if (cloudCtx) startAutoSyncLoop();
  }

  function stopAutoSyncLoop() {
    if (autoSyncTimer) { clearInterval(autoSyncTimer); autoSyncTimer = null; }
    if (autoPushTimer) { clearTimeout(autoPushTimer); autoPushTimer = null; }
  }

  function logoutAndWipe() {
    stopAutoSyncLoop();
    if (typeof stopQrLoginPolling === 'function') stopQrLoginPolling();
    appDb = null;
    cloudCtx = null;
    editingDateIso = null;
    hasUnsyncedWebChanges = false;
    lastSyncedEntriesJson = null;
    try { sessionStorage.removeItem('sluzbapro_active_session'); } catch {}
    if ($('sbPass')) $('sbPass').value = '';
    if ($('sbPassConfirm')) $('sbPassConfirm').value = '';
    if ($('localFilePass')) $('localFilePass').value = '';
    $('appView').classList.add('hidden');
    $('authView').classList.remove('hidden');
    showToast('authToast', 'Wylogowano i wyczyszczono wszystkie dane, sesję oraz hasła z pamięci przeglądarki.', 'ok');
  }

  // ---------- STAN SZYBKIEGO WSTAWIANIA, OKRESÓW I COFANIA ----------
  let quickPaintOpen = false;
  let activeBrush = null; // null | { type:'shift', id } | { type:'leave', key } | { type:'clear' }
  let activeReportPeriod = 'MONTH'; // MONTH | QUARTER | HALF_YEAR | YEAR
  let undoEntriesSnapshot = null;

  function saveUndoSnapshot() {
    undoEntriesSnapshot = JSON.parse(JSON.stringify(appDb.entriesMap));
    $('undoBatchBtn').classList.remove('hidden');
  }

  function applyQuickPaintToDay(iso) {
    if (!activeBrush || !appDb) return;
    if (activeBrush.type === 'clear') {
      delete appDb.entriesMap[iso];
    } else if (activeBrush.type === 'shift') {
      const prev = appDb.entriesMap[iso] || { dateIso: iso, leaveType: 'NONE', overtimeEarnedMinutes: 0, overtimeTakenMinutes: 0, overtimePaidMinutes: 0, note: '' };
      if (prev.shiftTemplateId === activeBrush.id) {
        prev.shiftTemplateId = null;
      } else {
        prev.shiftTemplateId = activeBrush.id;
        prev.customShiftTitle = '';
        prev.customShiftStartMinutes = null;
        prev.customShiftEndMinutes = null;
        prev.customShiftDurationMinutes = null;
      }
      appDb.entriesMap[iso] = prev;
    } else if (activeBrush.type === 'leave') {
      const prev = appDb.entriesMap[iso] || { dateIso: iso, shiftTemplateId: null, overtimeEarnedMinutes: 0, overtimeTakenMinutes: 0, overtimePaidMinutes: 0, note: '' };
      if (prev.leaveType === activeBrush.key) {
        if (prev.leaveType === 'OVERTIME_DAY_OFF') prev.overtimeTakenMinutes = 0;
        prev.leaveType = 'NONE';
      } else {
        prev.leaveType = activeBrush.key;
        if (activeBrush.key === 'OVERTIME_DAY_OFF') prev.overtimeTakenMinutes = 0;
        prev.shiftTemplateId = null;
        prev.customShiftTitle = '';
      }
      appDb.entriesMap[iso] = prev;
    } else if (activeBrush.type === 'take_ot') {
      const prev = appDb.entriesMap[iso] || { dateIso: iso, shiftTemplateId: null, leaveType: 'NONE', overtimeEarnedMinutes: 0, overtimeTakenMinutes: 0, overtimePaidMinutes: 0, note: '' };
      const isSame = prev.overtimeTakenMinutes === activeBrush.minutes && prev.leaveType !== 'OVERTIME_DAY_OFF';
      prev.overtimeTakenMinutes = isSame ? 0 : activeBrush.minutes;
      if (prev.leaveType === 'OVERTIME_DAY_OFF') prev.leaveType = 'NONE';
      appDb.entriesMap[iso] = prev;
    }
    renderAll();
    markDirtyHint();
  }

  function renderQuickPaintBar() {
    const bar = $('quickPaintBar');
    const toggleBtn = $('toggleQuickPaintBtn');
    const grid = $('calendarGrid');
    bar.classList.toggle('hidden', !quickPaintOpen);
    toggleBtn.className = quickPaintOpen ? 'btn btn-primary btn-sm' : 'btn btn-outline btn-sm';
    grid.classList.toggle('paint-mode', quickPaintOpen && activeBrush !== null);
    if (!quickPaintOpen || !appDb) return;

    const isAct = (t, v) => activeBrush && activeBrush.type === t && (t === 'clear' || t === 'take_ot' || activeBrush.id === v || activeBrush.key === v);
    const tplChips = appDb.templates.map(t => {
      const col = argbToCss(t.colorHex);
      return `<button type="button" class="brush-chip ${isAct('shift', t.id) ? 'active' : ''}" data-brush-shift="${escapeHtml(t.id)}"><span class="brush-dot" style="background:${col}"></span>${escapeHtml(t.name)}</button>`;
    }).join('');
    const quickLeaves = ['VACATION_CURRENT', 'VACATION_CARRYOVER', 'VACATION_ON_DEMAND', 'OVERTIME_DAY_OFF', 'SICK_80', 'DELEGATION'];
    const lvChips = quickLeaves.map(k => {
      const lt = LEAVE_TYPES[k];
      return `<button type="button" class="brush-chip ${isAct('leave', k) ? 'active' : ''}" data-brush-leave="${k}"><span class="brush-dot" style="background:${lt.color}"></span>${escapeHtml(lt.badge)}</button>`;
    }).join('');
    const customTakeLabel = (activeBrush && activeBrush.type === 'take_ot')
      ? `Odbiór −${fmtHours(activeBrush.minutes)}`
      : 'Odbiór (własne h)';

    bar.innerHTML =
      `<span style="font-size:11px;font-weight:800;color:var(--primary);margin-right:4px">Wybierz szablon i klikaj dni:</span>` +
      tplChips + lvChips +
      `<button type="button" class="brush-chip ${isAct('take_ot') ? 'active' : ''}" data-brush-take-ot="1"><span class="brush-dot" style="background:#84cc16"></span>${escapeHtml(customTakeLabel)}</button>` +
      `<button type="button" class="brush-chip ${isAct('clear') ? 'active' : ''}" data-brush-clear="1" style="border-color:var(--red);color:var(--red)">✕ Wyczyść dzień</button>`;

    bar.querySelectorAll('[data-brush-shift]').forEach(btn => {
      btn.onclick = () => {
        const id = btn.getAttribute('data-brush-shift');
        activeBrush = (activeBrush && activeBrush.type === 'shift' && activeBrush.id === id) ? null : { type: 'shift', id };
        renderQuickPaintBar();
      };
    });
    bar.querySelectorAll('[data-brush-leave]').forEach(btn => {
      btn.onclick = () => {
        const key = btn.getAttribute('data-brush-leave');
        activeBrush = (activeBrush && activeBrush.type === 'leave' && activeBrush.key === key) ? null : { type: 'leave', key };
        renderQuickPaintBar();
      };
    });
    const takeOtBtn = bar.querySelector('[data-brush-take-ot]');
    if (takeOtBtn) {
      takeOtBtn.onclick = () => {
        const defVal = (activeBrush && activeBrush.type === 'take_ot') ? String(activeBrush.minutes / 60) : '2';
        const raw = prompt('Wpisz liczbę godzin odbioru nadgodzin (np. 2, 3.5 lub 4):', defVal);
        if (raw === null) return;
        const hrs = Number(String(raw).trim().replace(',', '.'));
        if (!Number.isFinite(hrs) || hrs <= 0 || hrs > 24) {
          showToast('appToast', 'Podaj poprawną liczbę godzin od 0.25 do 24.', 'err');
          return;
        }
        activeBrush = { type: 'take_ot', minutes: Math.round(hrs * 60) };
        renderQuickPaintBar();
      };
    }
    const clr = bar.querySelector('[data-brush-clear]');
    if (clr) {
      clr.onclick = () => {
        activeBrush = (activeBrush && activeBrush.type === 'clear') ? null : { type: 'clear' };
        renderQuickPaintBar();
      };
    }
  }

  // ---------- RENDERING ----------
  function renderAll() {
    if (!appDb) return;
    const bal = globalOvertimeBalanceMin(appDb);
    const ngChip = $('globalNgChip');
    ngChip.textContent = `NG ${fmtHours(bal, true)}`;
    ngChip.className = `chip mono ${bal >= 0 ? 'green' : 'red'}`;

    renderQuickPaintBar();
    renderCalendar();
    renderReports();
    renderOvertime();
    renderDeadlines();
    renderSettings();
  }

  function renderCalendar() {
    const s = appDb.settings;
    applyAccentColor(s.accentColorHex);
    const tplById = Object.fromEntries(appDb.templates.map(t => [t.id, t]));
    const holidays = polishHolidays(activeYear);
    const todayIso = isoDate(new Date());
    $('monthTitle').textContent = `${MONTHS_PL[activeMonth]} ${activeYear}`;

    const startSun = Boolean(s.weekStartsOnSunday);
    if ($('calDowRow')) {
      const dowList = startSun
        ? [['Niedz.', 'sun'], ['Pon.', ''], ['Wt.', ''], ['Śr.', ''], ['Czw.', ''], ['Pt.', ''], ['Sob.', 'sat']]
        : [['Pon.', ''], ['Wt.', ''], ['Śr.', ''], ['Czw.', ''], ['Pt.', ''], ['Sob.', 'sat'], ['Niedz.', 'sun']];
      $('calDowRow').innerHTML = dowList.map(([lbl, cls]) => `<div class="dow-cell ${cls}">${lbl}</div>`).join('');
    }

    const first = new Date(activeYear, activeMonth, 1);
    const daysInMonth = new Date(activeYear, activeMonth + 1, 0).getDate();
    const leading = startSun ? first.getDay() : (first.getDay() + 6) % 7;
    const totalCells = (leading + daysInMonth > 35) ? 42 : 35;
    const gridStart = new Date(activeYear, activeMonth, 1 - leading);
    const normH = s.dailyNormHours || 8;
    const showHolidaysInCells = s.showHolidayNamesInCells !== false;
    const showNotes = s.calendarShowNotes !== false;
    const shiftMode = Number(s.calendarShiftDisplayMode || 0);
    const extraMode = Number(s.calendarExtraDisplayMode || 0);
    const otherMode = s.calendarOtherMonthsMode != null ? Number(s.calendarOtherMonthsMode) : 1;
    const holCss = argbToCss(s.holidayColorHex || 0xFFF87171);
    const todayStyle = Number(s.todayIndicatorStyle || 0);

    let monthServiceMin = 0;
    let monthEarnedMin = 0;
    let monthTakenMin = 0;
    let monthPaidMin = 0;

    const frag = document.createDocumentFragment();
    for (let i = 0; i < totalCells; i++) {
      const d = addDays(gridStart, i);
      const iso = isoDate(d);
      const inMonth = d.getMonth() === activeMonth;
      const dow = d.getDay();
      const hol = holidays[iso];
      const e = appDb.entriesMap[iso];
      const tpl = e && e.shiftTemplateId ? tplById[e.shiftTemplateId] : null;

      if (inMonth && e) {
        if (tpl) monthServiceMin += tpl.durationMinutes;
        else if (e.customShiftDurationMinutes) monthServiceMin += e.customShiftDurationMinutes;
        if (e.overtimeEarnedMinutes > 0) {
          monthServiceMin += e.overtimeEarnedMinutes;
          monthEarnedMin += e.overtimeEarnedMinutes;
        }
        monthTakenMin += effectiveTakenMin(e, normH);
        monthPaidMin += (e.overtimePaidMinutes || 0);
      }

      const cell = document.createElement('div');
      cell.className = 'day-cell' + ((dow === 0 || dow === 6 || hol) ? ' weekend' : '') + (!inMonth ? ' other-month' : '');
      if (!inMonth) {
        cell.style.opacity = otherMode === 3 ? '1' : (otherMode === 2 ? '0.72' : '0.45');
      }
      if (iso === todayIso && todayStyle === 2) {
        cell.style.boxShadow = 'inset 0 0 0 2px var(--primary)';
      }
      cell.onclick = () => {
        if (quickPaintOpen && activeBrush) {
          applyQuickPaintToDay(iso);
        } else {
          openDayModal(iso);
        }
      };

      const top = document.createElement('div');
      top.className = 'day-top';
      const num = document.createElement('span');
      const isTodayCell = iso === todayIso;
      num.className = 'day-num' + (isTodayCell && todayStyle === 0 ? ' today' : '') + (dow === 0 ? ' sun' : (dow === 6 ? ' sat' : ''));
      if (isTodayCell && todayStyle === 1) {
        num.style.border = '1.5px solid var(--primary)';
        num.style.color = 'var(--primary)';
        num.style.borderRadius = '999px';
        num.style.padding = '0 6px';
      } else if (hol && inMonth && !(isTodayCell && todayStyle === 0)) {
        num.style.color = holCss;
      }
      num.textContent = d.getDate();
      top.appendChild(num);
      cell.appendChild(top);

      const showEntries = inMonth || otherMode > 0;
      if (showEntries) {
        if (hol && inMonth && showHolidaysInCells) {
          const hDiv = document.createElement('div');
          hDiv.className = 'day-holiday';
          hDiv.style.color = holCss;
          hDiv.textContent = hol;
          cell.appendChild(hDiv);
        } else if (showNotes && e && e.note) {
          const nDiv = document.createElement('div');
          nDiv.className = 'day-note';
          nDiv.textContent = e.note;
          cell.appendChild(nDiv);
        }

        if (e && e.overtimeEarnedMinutes > 0) {
          const b = document.createElement('div');
          b.className = 'badge';
          b.style.background = '#b91c1c';
          b.textContent = extraMode === 1 ? '+NG' : `+${fmtHours(e.overtimeEarnedMinutes)} NG`;
          cell.appendChild(b);
        }

        if (e && e.leaveType && e.leaveType !== 'NONE') {
          const lt = LEAVE_TYPES[e.leaveType] || LEAVE_TYPES.VACATION_CURRENT;
          const b = document.createElement('div');
          b.className = 'badge';
          b.style.background = lt.color;
          b.textContent = e.leaveType === 'OVERTIME_DAY_OFF'
            ? (extraMode === 1 ? 'O' : `O -${fmtHours(effectiveTakenMin(e, normH))}`)
            : lt.badge;
          cell.appendChild(b);
        } else if (e && e.overtimeTakenMinutes > 0) {
          const b = document.createElement('div');
          b.className = 'badge';
          b.style.background = '#65a30d';
          b.textContent = extraMode === 1 ? 'O' : `O -${fmtHours(e.overtimeTakenMinutes)}`;
          cell.appendChild(b);
        }

        if (e && e.overtimePaidMinutes > 0) {
          const b = document.createElement('div');
          b.className = 'badge';
          b.style.background = '#d97706';
          b.textContent = extraMode === 1 ? 'EKW' : `EKW ${fmtHours(e.overtimePaidMinutes)}`;
          cell.appendChild(b);
        }

        if (tpl || (e && (e.customShiftTitle || e.customShiftDurationMinutes > 0))) {
          const b = document.createElement('div');
          b.className = 'badge';
          b.style.background = tpl ? argbToCss(tpl.colorHex) : argbToCss(e.customShiftColorHex || 0xFF0284C7);
          const title = tpl ? tpl.name : (e.customShiftTitle || 'Służba');
          const durMin = tpl ? tpl.durationMinutes : (e.customShiftDurationMinutes || 0);
          let sub = '';
          if (shiftMode === 0) {
            sub = tpl
              ? `${fmtClockPref(tpl.startMinutes)}–${fmtClockPref(tpl.endMinutes)}`
              : (e.customShiftStartMinutes != null && e.customShiftEndMinutes != null
                  ? `${fmtClockPref(e.customShiftStartMinutes)}–${fmtClockPref(e.customShiftEndMinutes)}` : '');
          } else if (shiftMode === 1 && durMin > 0) {
            sub = fmtClock(durMin);
          }
          b.innerHTML = `${escapeHtml(title)}${sub ? `<small>${sub}</small>` : ''}`;
          cell.appendChild(b);
        }
      }

      frag.appendChild(cell);
    }

    const grid = $('calendarGrid');
    grid.innerHTML = '';
    grid.appendChild(frag);
    grid.classList.toggle('paint-mode', quickPaintOpen && activeBrush !== null);

    const statutoryNormMin = calcMonthNormMin(activeYear, activeMonth, normH);
    const absenceRedMin = calcMonthAbsenceReductionMin(activeYear, activeMonth, normH, appDb.entriesMap);
    const effNormMin = Math.max(0, statutoryNormMin - absenceRedMin);
    $('monthServiceChip').textContent = absenceRedMin > 0
      ? `Służba: ${fmtHours(monthServiceMin)} / norma ${fmtHours(effNormMin)} (baz. ${fmtHours(statutoryNormMin)})`
      : `Służba: ${fmtHours(monthServiceMin)} / norma ${fmtHours(effNormMin)}`;

    const monthNetNgMin = monthEarnedMin - monthTakenMin - monthPaidMin;
    const earnedEl = $('monthEarnedChip');
    earnedEl.textContent = `NG mies.: ${monthNetNgMin === 0 ? '0h' : fmtHours(monthNetNgMin, true)}`;
    earnedEl.className = `chip ${monthNetNgMin > 0 ? 'green' : (monthNetNgMin < 0 ? 'gold' : '')}`;

    // Pigułka pozostałego urlopu w nagłówku kalendarza
    const yrPrefix = `${activeYear}-`;
    let baseUsed = 0, carryUsed = 0, addUsed = 0;
    for (const e of Object.values(appDb.entriesMap)) {
      if (!e.dateIso.startsWith(yrPrefix)) continue;
      if (e.leaveType === 'VACATION_CURRENT' || e.leaveType === 'VACATION_ON_DEMAND') baseUsed++;
      if (e.leaveType === 'VACATION_CARRYOVER') carryUsed++;
      if (e.leaveType === 'VACATION_ADDITIONAL') addUsed++;
    }
    const addEnt = s.additionalVacationManualOverride != null
      ? s.additionalVacationManualOverride
      : additionalLeaveRecommendation(s.serviceYears || 5, s.officerAge || 35);
    const totalEnt = (s.baseVacationDays || 26) + (s.carryoverVacationDays || 0) + addEnt;
    const totalRem = Math.max(0, totalEnt - baseUsed - carryUsed - addUsed);
    if ($('monthVacChip')) $('monthVacChip').textContent = `Urlop: ${totalRem}/${totalEnt} d`;
  }

  function getReportMonthRange() {
    if (activeReportPeriod === 'YEAR') return { startM: 0, endM: 11, label: `Rok ${activeYear}` };
    if (activeReportPeriod === 'HALF_YEAR') {
      const h = activeMonth < 6 ? 0 : 6;
      return { startM: h, endM: h + 5, label: `${h === 0 ? 'I' : 'II'} półrocze ${activeYear}` };
    }
    if (activeReportPeriod === 'QUARTER') {
      const q = Math.floor(activeMonth / 3);
      return { startM: q * 3, endM: q * 3 + 2, label: `Q${q + 1} ${activeYear}` };
    }
    return { startM: activeMonth, endM: activeMonth, label: `${MONTHS_PL[activeMonth]} ${activeYear}` };
  }

  function renderReports() {
    const s = appDb.settings;
    const normH = s.dailyNormHours || 8;
    const bal = globalOvertimeBalanceMin(appDb);
    const rate = hourlyRatePln(s);
    const estPln = Math.max(0, bal) / 60 * rate;

    const range = getReportMonthRange();
    if ($('reportPeriodLabel')) $('reportPeriodLabel').textContent = range.label;
    document.querySelectorAll('.rep-period-btn').forEach(b => {
      const isCur = b.getAttribute('data-period') === activeReportPeriod;
      b.className = isCur ? 'btn btn-primary btn-sm rep-period-btn' : 'btn btn-outline btn-sm rep-period-btn';
    });

    const tplById = Object.fromEntries(appDb.templates.map(t => [t.id, t]));
    let periodStatNormMin = 0, periodAbsenceRedMin = 0, periodWorkMin = 0, periodEarnedMin = 0, periodTakenMin = 0;
    for (let m = range.startM; m <= range.endM; m++) {
      periodStatNormMin += calcMonthNormMin(activeYear, m, normH);
      periodAbsenceRedMin += calcMonthAbsenceReductionMin(activeYear, m, normH, appDb.entriesMap);
      const pfx = `${activeYear}-${String(m + 1).padStart(2, '0')}-`;
      for (const e of Object.values(appDb.entriesMap)) {
        if (!e.dateIso.startsWith(pfx)) continue;
        const tpl = e.shiftTemplateId ? tplById[e.shiftTemplateId] : null;
        if (tpl) periodWorkMin += tpl.durationMinutes;
        else if (e.customShiftDurationMinutes) periodWorkMin += e.customShiftDurationMinutes;
        periodWorkMin += (e.overtimeEarnedMinutes || 0);
        periodEarnedMin += (e.overtimeEarnedMinutes || 0);
        periodTakenMin += effectiveTakenMin(e, normH);
      }
    }
    const periodNormMin = Math.max(0, periodStatNormMin - periodAbsenceRedMin);

    const yrPrefix = `${activeYear}-`;
    let baseUsed = 0, carryUsed = 0, addUsed = 0, onDemandUsed = 0, childUsed = 0, sickDays = 0;
    for (const e of Object.values(appDb.entriesMap)) {
      if (!e.dateIso.startsWith(yrPrefix)) continue;
      if (e.leaveType === 'VACATION_CURRENT') baseUsed++;
      if (e.leaveType === 'VACATION_ON_DEMAND') { baseUsed++; onDemandUsed++; }
      if (e.leaveType === 'VACATION_CARRYOVER') carryUsed++;
      if (e.leaveType === 'VACATION_ADDITIONAL') addUsed++;
      if (e.leaveType === 'CHILDCARE') childUsed++;
      if (e.leaveType === 'SICK_80' || e.leaveType === 'SICK_100') sickDays++;
    }
    const addEnt = s.additionalVacationManualOverride != null
      ? s.additionalVacationManualOverride
      : additionalLeaveRecommendation(s.serviceYears || 5, s.officerAge || 35);
    const baseRem = Math.max(0, (s.baseVacationDays || 26) - baseUsed);
    const carryRem = Math.max(0, (s.carryoverVacationDays || 0) - carryUsed);
    const addRem = Math.max(0, addEnt - addUsed);
    const totalVacRem = baseRem + carryRem + addRem;

    const normDetail = periodAbsenceRedMin > 0
      ? `Norma: ${fmtHours(periodNormMin)} (baz. ${fmtHours(periodStatNormMin)} − ${fmtHours(periodAbsenceRedMin)} wolne)`
      : `Norma okresu: ${fmtHours(periodNormMin)}`;

    $('reportsKpiGrid').innerHTML = `
      <div class="card">
        <div class="kpi-label">Czas służby (${range.label})</div>
        <div class="kpi-value mono" style="color:var(--primary)">${fmtHours(periodWorkMin)}</div>
        <div class="kpi-sub">${normDetail} • NG +${fmtHours(periodEarnedMin)} / -${fmtHours(periodTakenMin)}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Globalne saldo NG (1:1)</div>
        <div class="kpi-value mono" style="color:${bal >= 0 ? 'var(--green)' : 'var(--red)'}">${fmtHours(bal, true)}</div>
        <div class="kpi-sub">≈ ${(bal / 60 / normH).toFixed(2)} dni • Ekwiwalent: <strong style="color:var(--gold)">${fmtPln(estPln)}</strong></div>
      </div>
      <div class="card">
        <div class="kpi-label">Urlop pozostały (${activeYear})</div>
        <div class="kpi-value" style="color:var(--green)">${totalVacRem} dni</div>
        <div class="kpi-sub">Bieżący: ${baseRem} • Zaległy: ${carryRem} • Dodatk.: ${addRem}${sickDays > 0 ? ` • L4: ${sickDays} d` : ''}</div>
      </div>
    `;

    const poolRow = (label, used, total, color) => {
      const rem = Math.max(0, total - used);
      const pct = total > 0 ? Math.min(100, Math.round(used / total * 100)) : 0;
      return `
        <div class="progress-item">
          <div class="progress-head"><span>${label}</span><strong style="color:${color}">${rem} / ${total} d</strong></div>
          <div class="progress-bar"><div class="progress-fill" style="width:${pct}%;background:${color}"></div></div>
        </div>`;
    };
    $('leavePoolsBox').innerHTML =
      poolRow(`Urlop bieżący (w tym UŻ: ${onDemandUsed}/4)`, baseUsed, s.baseVacationDays || 26, '#16a34a') +
      poolRow('Urlop zaległy', carryUsed, s.carryoverVacationDays || 0, '#15803d') +
      poolRow(`Urlop dodatkowy (staż ${Number(s.serviceYears || 0)} l. / wiek ${Number(s.officerAge || 0)} l.)`, addUsed, addEnt, '#0d9488') +
      poolRow('Opieka nad dzieckiem (art. 188)', childUsed, 2, '#0284c7');

    $('yearlyTableHeading').textContent = `Zestawienie roczne nadgodzin (${activeYear})`;
    let cum = s.openingOvertimeMinutes || 0;
    const rowsHtml = MONTHS_PL.map((mName, idx) => {
      const pfx = `${activeYear}-${String(idx + 1).padStart(2, '0')}-`;
      let earned = 0, taken = 0, paid = 0;
      for (const e of Object.values(appDb.entriesMap)) {
        if (!e.dateIso.startsWith(pfx)) continue;
        earned += e.overtimeEarnedMinutes || 0;
        taken += effectiveTakenMin(e, normH);
        paid += e.overtimePaidMinutes || 0;
      }
      cum += earned - taken - paid;
      return `
        <tr class="${idx === activeMonth ? 'current-row' : ''}">
          <td><strong>${mName}</strong></td>
          <td class="num">${fmtHours(earned)}</td>
          <td class="num">${fmtHours(taken)}</td>
          <td class="num" style="color:var(--gold)">${fmtHours(paid)}</td>
          <td class="num" style="font-weight:700;color:${cum >= 0 ? 'var(--green)' : 'var(--red)'}">${fmtHours(cum, true)}</td>
        </tr>`;
    }).join('');
    $('yearlyTableBody').innerHTML = rowsHtml;
    renderLeaveRegister();
  }

  let leaveRegisterFilter = 'ALL';
  function shortWeekdayPl(iso) {
    if (!iso || iso.length < 10) return '';
    const d = new Date(iso + 'T12:00:00');
    if (Number.isNaN(d.getTime())) return '';
    return ['Niedz.', 'Pon.', 'Wt.', 'Śr.', 'Czw.', 'Pt.', 'Sob.'][d.getDay()] || '';
  }

  function renderLeaveRegister() {
    const filtersHost = $('leaveRegisterFilters');
    const box = $('leaveRegisterBox');
    const heading = $('leaveRegisterHeading');
    if (!filtersHost || !box || !heading) return;

    const pfxYear = `${activeYear}-`;
    const VAC_TYPES = new Set(['VACATION_CURRENT', 'VACATION_CARRYOVER', 'VACATION_ADDITIONAL', 'VACATION_ON_DEMAND']);
    const filterDefs = [
      ['ALL', 'Wszystkie'],
      ['VACATION', 'Wypoczynkowy'],
      ['CURRENT', 'Bieżący'],
      ['CARRYOVER', 'Zaległy'],
      ['ADDITIONAL', 'Dodatkowy'],
      ['ON_DEMAND', 'UŻ'],
      ['CHILDCARE', 'Opieka'],
      ['OTHER', 'Inne / L4']
    ];

    filtersHost.replaceChildren();
    for (const [key, label] of filterDefs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `btn btn-sm ${leaveRegisterFilter === key ? 'btn-primary' : 'btn-outline'}`;
      btn.textContent = label;
      btn.onclick = () => {
        leaveRegisterFilter = key;
        renderLeaveRegister();
      };
      filtersHost.appendChild(btn);
    }

    const filtered = Object.values(appDb.entriesMap)
      .filter(e => e && e.dateIso && e.dateIso.startsWith(pfxYear) && e.leaveType && e.leaveType !== 'NONE')
      .filter(e => {
        if (leaveRegisterFilter === 'VACATION') return VAC_TYPES.has(e.leaveType);
        if (leaveRegisterFilter === 'CURRENT') return e.leaveType === 'VACATION_CURRENT';
        if (leaveRegisterFilter === 'CARRYOVER') return e.leaveType === 'VACATION_CARRYOVER';
        if (leaveRegisterFilter === 'ADDITIONAL') return e.leaveType === 'VACATION_ADDITIONAL';
        if (leaveRegisterFilter === 'ON_DEMAND') return e.leaveType === 'VACATION_ON_DEMAND';
        if (leaveRegisterFilter === 'CHILDCARE') return e.leaveType === 'CHILDCARE';
        if (leaveRegisterFilter === 'OTHER') return !VAC_TYPES.has(e.leaveType) && e.leaveType !== 'CHILDCARE';
        return true;
      })
      .sort((a, b) => a.dateIso.localeCompare(b.dateIso));

    heading.textContent = `Rejestr urlopów (${activeYear}) — ${filtered.length} dni`;
    box.replaceChildren();

    if (filtered.length === 0) {
      const empty = document.createElement('div');
      empty.style.cssText = 'color:var(--text-muted);font-size:13px;padding:12px 4px';
      empty.textContent = `Brak wpisanych urlopów dla wybranych filtrów w roku ${activeYear}. Kliknij dowolny dzień w Kalendarzu, aby dodać urlop.`;
      box.appendChild(empty);
      return;
    }

    const byMonth = new Map();
    for (const e of filtered) {
      const ym = e.dateIso.slice(0, 7);
      if (!byMonth.has(ym)) byMonth.set(ym, []);
      byMonth.get(ym).push(e);
    }
    const sortedMonths = [...byMonth.entries()].sort((a, b) => b[0].localeCompare(a[0]));

    sortedMonths.forEach(([ym, list], idx) => {
      const mIdx = Math.max(0, Math.min(11, Number(ym.slice(5, 7)) - 1));
      const mTitle = `${MONTHS_PL[mIdx]} ${ym.slice(0, 4)}`;
      const counts = new Map();
      for (const e of list) counts.set(e.leaveType, (counts.get(e.leaveType) || 0) + 1);
      const breakdown = [...counts.entries()]
        .sort((a, b) => b[1] - a[1])
        .map(([lt, cnt]) => {
          const info = LEAVE_TYPES[lt] || { badge: lt, label: lt };
          return `${info.badge || info.label}: ${cnt}`;
        })
        .join(' • ');

      const details = document.createElement('details');
      details.setAttribute('name', 'leave-reg-acc');
      details.className = 'accordion-card border-green';
      if (idx === 0) details.open = true;
      details.style.cssText = 'padding:12px 14px;border-radius:14px;background:var(--surface-2)';

      const summary = document.createElement('summary');
      summary.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:10px;cursor:pointer';
      const titleWrap = document.createElement('span');
      const strongTitle = document.createElement('strong');
      strongTitle.textContent = mTitle;
      const bdSpan = document.createElement('span');
      bdSpan.style.cssText = 'font-size:12px;color:var(--text-muted);margin-left:8px';
      bdSpan.textContent = breakdown;
      titleWrap.append(strongTitle, bdSpan);
      const chip = document.createElement('span');
      chip.className = 'chip green mono';
      chip.textContent = `${list.length} d`;
      summary.append(titleWrap, chip);

      const body = document.createElement('div');
      body.className = 'acc-body';
      body.style.marginTop = '10px';
      const table = document.createElement('table');
      const thead = document.createElement('thead');
      const hRow = document.createElement('tr');
      for (const col of ['Data', 'Dzień', 'Rodzaj urlopu', 'Uwagi']) {
        const th = document.createElement('th');
        th.textContent = col;
        hRow.appendChild(th);
      }
      thead.appendChild(hRow);

      const tbody = document.createElement('tbody');
      for (const e of list) {
        const info = LEAVE_TYPES[e.leaveType] || { label: e.leaveType, badge: '', color: '#16a34a' };
        const safeCol = /^#[0-9a-fA-F]{6}$/.test(info.color || '') ? info.color : '#16a34a';
        const tr = document.createElement('tr');
        tr.style.cursor = 'pointer';
        tr.onclick = () => openDayModal(e.dateIso);

        const tdDate = document.createElement('td');
        tdDate.className = 'mono';
        const strongDate = document.createElement('strong');
        strongDate.textContent = fmtDisplayDate(e.dateIso);
        tdDate.appendChild(strongDate);

        const tdDow = document.createElement('td');
        tdDow.style.color = 'var(--text-muted)';
        tdDow.textContent = shortWeekdayPl(e.dateIso);

        const tdType = document.createElement('td');
        const typeWrap = document.createElement('span');
        typeWrap.style.cssText = 'display:inline-flex;align-items:center;gap:6px';
        const dot = document.createElement('span');
        dot.style.cssText = `width:9px;height:9px;border-radius:50%;background:${safeCol};display:inline-block;flex-shrink:0`;
        const lbl = document.createElement('span');
        lbl.textContent = info.label;
        typeWrap.append(dot, lbl);
        tdType.appendChild(typeWrap);

        const tdNote = document.createElement('td');
        tdNote.textContent = e.note || '—';

        tr.append(tdDate, tdDow, tdType, tdNote);
        tbody.appendChild(tr);
      }

      table.append(thead, tbody);
      body.appendChild(table);
      details.append(summary, body);
      box.appendChild(details);
    });
  }

  function renderOvertime() {
    const normH = appDb.settings.dailyNormHours || 8;
    const bal = globalOvertimeBalanceMin(appDb);
    const rate = hourlyRatePln(appDb.settings);
    $('otBigBalance').textContent = fmtHours(bal, true);
    $('otBigBalance').style.color = bal >= 0 ? 'var(--green)' : 'var(--red)';
    $('otBigEquiv').textContent = `${fmtPln(Math.max(0, bal) / 60 * rate)} brutto`;
    $('otPayoutResetBtn').disabled = bal <= 0;

    const list = Object.values(appDb.entriesMap)
      .filter(e => e.overtimeEarnedMinutes > 0 || e.overtimeTakenMinutes > 0 || e.overtimePaidMinutes > 0 || e.leaveType === 'OVERTIME_DAY_OFF')
      .sort((a, b) => b.dateIso.localeCompare(a.dateIso));

    $('overtimeRegisterBody').innerHTML = list.length === 0
      ? `<tr><td colspan="5" style="color:var(--text-muted);text-align:center;padding:20px">Brak wpisów nadgodzin. Kliknij dowolny dzień w Kalendarzu, aby dodać.</td></tr>`
      : list.map(e => `
          <tr style="cursor:pointer" data-edit-iso="${escapeHtml(e.dateIso)}">
            <td class="mono"><strong>${escapeHtml(fmtDisplayDate(e.dateIso))}</strong></td>
            <td class="num" style="color:var(--red)">${e.overtimeEarnedMinutes > 0 ? '+' + fmtHours(e.overtimeEarnedMinutes) : '—'}</td>
            <td class="num" style="color:var(--green)">${effectiveTakenMin(e, normH) > 0 ? '-' + fmtHours(effectiveTakenMin(e, normH)) : '—'}</td>
            <td class="num" style="color:var(--gold)">${e.overtimePaidMinutes > 0 ? fmtHours(e.overtimePaidMinutes) : '—'}</td>
            <td>${escapeHtml(e.note || (e.leaveType === 'OVERTIME_DAY_OFF' ? 'Dzień wolny za NG' : ''))}</td>
          </tr>`).join('');

    $('overtimeRegisterBody').querySelectorAll('tr[data-edit-iso]').forEach(tr => {
      tr.onclick = () => openDayModal(tr.getAttribute('data-edit-iso'));
    });
  }

  function renderDeadlines() {
    const box = $('deadlinesList');
    const sorted = appDb.deadlines.slice().sort((a, b) => Number(a.completed) - Number(b.completed) || a.dueDateIso.localeCompare(b.dueDateIso));
    if (sorted.length === 0) {
      box.innerHTML = `<div class="card" style="color:var(--text-muted)">Brak zaplanowanych terminów. Kliknij „+ Nowy termin”.</div>`;
      return;
    }
    const today = new Date(); today.setHours(0, 0, 0, 0);
    box.innerHTML = sorted.map(dl => {
      const due = new Date(dl.dueDateIso + 'T00:00:00');
      const diff = Math.round((due - today) / 86400000);
      const badge = dl.completed ? 'WYKONANE' : (diff < 0 ? `PO TERMINIE (${-diff} d)` : (diff === 0 ? 'DZISIAJ!' : `Za ${diff} dni`));
      const badgeCls = dl.completed ? 'green' : (diff <= 14 ? 'red' : 'gold');
      return `
        <div class="card" style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 16px">
          <div style="display:flex;align-items:center;gap:12px">
            <input type="checkbox" ${dl.completed ? 'checked' : ''} data-dl-toggle="${escapeHtml(dl.id)}" style="width:18px;height:18px;accent-color:var(--green);cursor:pointer" />
            <div>
              <div style="font-weight:700;${dl.completed ? 'text-decoration:line-through;opacity:0.6' : ''}">${escapeHtml(dl.title)}</div>
              <div style="font-size:12px;color:var(--text-muted)">${escapeHtml(fmtDisplayDate(dl.dueDateIso))}${dl.notes ? ' • ' + escapeHtml(dl.notes) : ''}</div>
            </div>
          </div>
          <div style="display:flex;align-items:center;gap:8px">
            <span class="chip ${badgeCls}">${escapeHtml(badge)}</span>
            <button class="btn btn-danger btn-sm" type="button" data-dl-del="${escapeHtml(dl.id)}">Usuń</button>
          </div>
        </div>`;
    }).join('');

    box.querySelectorAll('[data-dl-toggle]').forEach(cb => {
      cb.onchange = () => {
        const id = cb.getAttribute('data-dl-toggle');
        appDb.deadlines = appDb.deadlines.map(d => d.id === id ? Object.assign({}, d, { completed: !d.completed }) : d);
        renderDeadlines();
        markDirtyHint();
      };
    });
    box.querySelectorAll('[data-dl-del]').forEach(btn => {
      btn.onclick = () => {
        const id = btn.getAttribute('data-dl-del');
        appDb.deadlines = appDb.deadlines.filter(d => d.id !== id);
        renderDeadlines();
        markDirtyHint();
      };
    });
  }

  function escapeHtml(s) {
    return (s == null ? '' : String(s)).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }

  function markDirtyHint() {
    if (!cloudCtx) return;
    hasUnsyncedWebChanges = true;
    updateSyncBadge('⟳ Zapisywanie w chmurze...', 'var(--primary)');
    if (autoPushTimer) clearTimeout(autoPushTimer);
    autoPushTimer = setTimeout(() => {
      syncWebWithCloud({ silent: true, pushIfDirty: true });
    }, 700);
  }

  const TAB_SESSION_MAX_TTL_MS = 8 * 60 * 60 * 1000;

  function persistTabSessionIfAllowed() {
    if (!cloudCtx || !cloudCtx.keepInTab) return;
    try {
      // H13: NIGDY nie zapisujemy refreshToken w sessionStorage; zapisujemy wyłącznie krótkotrwały accessToken z twardym TTL 8h!
      const safeSession = cloudCtx.session ? {
        accessToken: cloudCtx.session.accessToken,
        userId: cloudCtx.session.userId,
        email: cloudCtx.session.email,
        obtainedAt: cloudCtx.session.obtainedAt || Date.now()
      } : null;
      sessionStorage.setItem('sluzbapro_active_session', JSON.stringify({
        v: 2,
        savedAt: Date.now(),
        url: cloudCtx.url,
        anonKey: cloudCtx.anonKey,
        session: safeSession,
        vaultPass: cloudCtx.vaultPass,
        revision: cloudCtx.revision
      }));
    } catch {}
  }

  async function ensureFreshWebSession() {
    if (!cloudCtx || !cloudCtx.session) throw new Error('Brak aktywnej sesji chmury.');
    const ageMs = Date.now() - (cloudCtx.session.obtainedAt || 0);
    if (ageMs < 45 * 60 * 1000) return cloudCtx.session;
    if (cloudCtx.session.refreshToken) {
      const fresh = await supabaseRefreshSession(cloudCtx.url, cloudCtx.anonKey, cloudCtx.session.refreshToken);
      cloudCtx.session = fresh;
      persistTabSessionIfAllowed();
      return fresh;
    }
    return cloudCtx.session;
  }

  async function syncWebWithCloud({ silent = true, pushIfDirty = true } = {}) {
    if (!cloudCtx || !appDb || syncInProgress) return;
    syncInProgress = true;
    const syncBtn = $('cloudSyncNowBtn');
    if (syncBtn) syncBtn.disabled = true;
    if (!silent) updateSyncBadge('⟳ Synchronizacja...', 'var(--primary)');

    try {
      let session = await ensureFreshWebSession();
      let meta;
      try {
        meta = await supabaseFetchMeta(cloudCtx.url, cloudCtx.anonKey, session);
      } catch (e) {
        if (cloudCtx.session.refreshToken && /401|403/.test(String(e.message || ''))) {
          session = await supabaseRefreshSession(cloudCtx.url, cloudCtx.anonKey, cloudCtx.session.refreshToken);
          cloudCtx.session = session;
          persistTabSessionIfAllowed();
          meta = await supabaseFetchMeta(cloudCtx.url, cloudCtx.anonKey, session);
        } else {
          throw e;
        }
      }

      const remoteRev = meta ? Number(meta.revision || 0) : 0;

      // Ochrona anti-rollback (#5): serwer nie może cofnąć rewizji poniżej lokalnej
      if (meta && cloudCtx.revision > 0 && remoteRev < cloudCtx.revision) {
        throw new Error('Wykryto cofnięcie rewizji sejfu w chmurze (ochrona anti-rollback).');
      }

      // 1) Brak sejfu w chmurze lub mamy lokalne zmiany przy tej samej rewizji -> Atomowy CAS Auto-Push!
      if (!meta || (hasUnsyncedWebChanges && pushIfDirty && remoteRev <= cloudCtx.revision)) {
        const expectedRev = meta ? remoteRev : 0;
        const nextRev = expectedRev + 1;
        const plain = serializeDbToAndroidJson(appDb);
        const encrypted = await encryptBackupWithPassword(plain, cloudCtx.vaultPass);
        const pushed = await supabasePushVault(cloudCtx.url, cloudCtx.anonKey, session, encrypted, nextRev, expectedRev);
        cloudCtx.revision = Number(pushed.revision || nextRev);
        hasUnsyncedWebChanges = false;
        lastSyncedEntriesJson = snapshotEntriesMap(appDb.entriesMap);
        persistTabSessionIfAllowed();
        updateSyncBadge(`✓ Zsynchronizowano • ${formatSyncClock()}`, 'var(--green)');
        if (!silent) showToast('appToast', `Zaszyfrowano i zsynchronizowano z chmurą.`, 'ok');
        return;
      }

      // 2) W chmurze pojawiła się nowsza rewizja (zmiana z telefonu!)
      if (remoteRev > cloudCtx.revision) {
        // Nie przerywaj otwartego okna edycji — dociągniemy po zamknięciu modala
        if (editingDateIso !== null || !$('deadlineModal').classList.contains('hidden')) {
          return;
        }
        const snap = await supabasePullVault(cloudCtx.url, cloudCtx.anonKey, session);
        if (!snap) return;
        const snapRev = Number(snap.revision || remoteRev);
        if (cloudCtx.revision > 0 && snapRev < cloudCtx.revision) {
          throw new Error('Wykryto cofnięcie rewizji sejfu podczas pobierania (anti-rollback).');
        }
        const plain = await decryptBackupWithPassword(snap.encrypted_payload, cloudCtx.vaultPass);
        const remoteDb = normalizeDb(JSON.parse(plain));

        if (!hasUnsyncedWebChanges) {
          appDb = remoteDb;
          cloudCtx.revision = snapRev;
          lastSyncedEntriesJson = snapshotEntriesMap(appDb.entriesMap);
          persistTabSessionIfAllowed();
          renderAll();
          updateSyncBadge(`✓ Zsynchronizowano • ${formatSyncClock()}`, 'var(--green)');
          showToast('appToast', `Zsynchronizowano nowe zmiany z telefonu.`, 'ok');
        } else {
          // 3-way merge równoległych zmian telefon + Windows + Atomowy CAS Push!
          const mergedEntries = mergeEntriesThreeWayWeb(lastSyncedEntriesJson, appDb.entriesMap, remoteDb.entriesMap);
          appDb = Object.assign({}, remoteDb, { entriesMap: mergedEntries });
          const nextRev = snapRev + 1;
          const encrypted = await encryptBackupWithPassword(serializeDbToAndroidJson(appDb), cloudCtx.vaultPass);
          const pushed = await supabasePushVault(cloudCtx.url, cloudCtx.anonKey, session, encrypted, nextRev, snapRev);
          cloudCtx.revision = Number(pushed.revision || nextRev);
          hasUnsyncedWebChanges = false;
          lastSyncedEntriesJson = snapshotEntriesMap(appDb.entriesMap);
          persistTabSessionIfAllowed();
          renderAll();
          updateSyncBadge(`✓ Zsynchronizowano • ${formatSyncClock()}`, 'var(--green)');
          showToast('appToast', `Połączono zmiany z telefonu i Windows.`, 'ok');
        }
        return;
      }

      // 3) Wszystko aktualne
      updateSyncBadge(`✓ Zsynchronizowano • ${formatSyncClock()}`, 'var(--green)');
      if (!silent) showToast('appToast', `Grafik jest aktualny.`, 'ok');
    } catch (err) {
      updateSyncBadge(`⚠ Błąd sync (kliknij ⟳)`, 'var(--red)');
      if (!silent) showToast('appToast', err.message || 'Błąd synchronizacji z chmurą.', 'err');
    } finally {
      syncInProgress = false;
      if (syncBtn) syncBtn.disabled = false;
    }
  }

  function startAutoSyncLoop() {
    stopAutoSyncLoop();
    autoSyncTimer = setInterval(() => {
      if (document.visibilityState === 'visible' && cloudCtx && appDb) {
        syncWebWithCloud({ silent: true, pushIfDirty: true });
      }
    }, 12000);
  }

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && cloudCtx && appDb) {
      syncWebWithCloud({ silent: true, pushIfDirty: true });
    }
  });
  window.addEventListener('focus', () => {
    if (cloudCtx && appDb) {
      syncWebWithCloud({ silent: true, pushIfDirty: true });
    }
  });

  // ---------- RENDEROWANIE USTAWIEŃ (1:1 z Androidem) ----------
  function renderSettings() {
    if (!appDb) return;
    const s = appDb.settings;
    if ($('setServiceYears')) $('setServiceYears').value = s.serviceYears ?? 5;
    if ($('setOfficerAge')) $('setOfficerAge').value = s.officerAge ?? 35;
    if ($('setBaseVac')) $('setBaseVac').value = s.baseVacationDays ?? 26;
    if ($('setCarryVac')) $('setCarryVac').value = s.carryoverVacationDays ?? 0;
    if ($('setAddVacOverride')) $('setAddVacOverride').value = s.additionalVacationManualOverride != null ? s.additionalVacationManualOverride : '';
    if ($('setDailyNorm')) $('setDailyNorm').value = s.dailyNormHours ?? 8;
    if ($('setOpeningOt')) $('setOpeningOt').value = ((s.openingOvertimeMinutes || 0) / 60);
    if ($('setSalaryBrutto')) $('setSalaryBrutto').value = s.monthlySalaryBrutto ?? 6500;
    if ($('setManualRate')) $('setManualRate').value = s.manualHourlyRate != null ? s.manualHourlyRate : '';

    if ($('setDateFormat')) $('setDateFormat').value = s.dateFormatPattern || 'dd-MM-yyyy';
    if ($('setWeekStart')) $('setWeekStart').value = s.weekStartsOnSunday ? 'sun' : 'mon';
    if ($('setClockFormat')) $('setClockFormat').value = s.use24HourClock === false ? '12h' : '24h';
    if ($('setAccentColor')) $('setAccentColor').value = argbToCss(s.accentColorHex || 0xFF38BDF8).toLowerCase();
    if ($('setHolidayColor')) $('setHolidayColor').value = argbToCss(s.holidayColorHex || 0xFFF87171).toLowerCase();
    if ($('setShowHolidays')) $('setShowHolidays').checked = s.showHolidayNamesInCells !== false;
    if ($('setShowNotes')) $('setShowNotes').checked = s.calendarShowNotes !== false;
    if ($('setShiftDisplayMode')) $('setShiftDisplayMode').value = String(s.calendarShiftDisplayMode ?? 0);
    if ($('setExtraDisplayMode')) $('setExtraDisplayMode').value = String(s.calendarExtraDisplayMode ?? 0);
    if ($('setOtherMonthsMode')) $('setOtherMonthsMode').value = String(s.calendarOtherMonthsMode ?? 1);
    if ($('setTodayIndicator')) $('setTodayIndicator').value = String(s.todayIndicatorStyle ?? 0);

    const box = $('settingsTemplatesList');
    if (!box) return;
    box.innerHTML = appDb.templates.map(t => {
      const col = argbToCss(t.colorHex);
      return `
        <div class="tpl-row">
          <div style="display:flex;align-items:center;gap:10px">
            <span class="brush-dot" style="width:14px;height:14px;background:${col}"></span>
            <div>
              <div style="font-weight:800;font-size:13px">${escapeHtml(t.name)}</div>
              <div style="font-size:11px;color:var(--text-muted)">${fmtClockPref(t.startMinutes)}–${fmtClockPref(t.endMinutes)} (${fmtHours(t.durationMinutes)})</div>
            </div>
          </div>
          <button type="button" class="btn btn-danger btn-sm" data-del-tpl="${escapeHtml(t.id)}">Usuń</button>
        </div>`;
    }).join('');
    box.querySelectorAll('[data-del-tpl]').forEach(btn => {
      btn.onclick = () => {
        if (appDb.templates.length <= 1) { showToast('appToast', 'Musi pozostać co najmniej 1 szablon zmiany.', 'err'); return; }
        const id = btn.getAttribute('data-del-tpl');
        appDb.templates = appDb.templates.filter(t => t.id !== id);
        renderAll();
        markDirtyHint();
      };
    });
  }

  function parseTimeToMin(hhmm) {
    if (!hhmm || !hhmm.includes(':')) return null;
    const [h, m] = hhmm.split(':').map(Number);
    if (Number.isNaN(h) || Number.isNaN(m)) return null;
    return h * 60 + m;
  }

  function hexCssToArgbLong(hex) {
    const clean = String(hex || '#2196F3').replace('#', '');
    return parseInt('FF' + clean.padStart(6, '0'), 16);
  }

  // ---------- ERGONOMICZNY MODAL DNIA (1:1 jak w Android v1.8+) ----------
  let modalSelectedShiftId = null;
  let modalSelectedLeave = 'NONE';

  function setDayModalTab(tab) {
    document.querySelectorAll('.picker-tab').forEach(b => b.classList.toggle('active', b.getAttribute('data-mtab') === tab));
    ['shift', 'leave', 'ot'].forEach(t => $(`mtab-${t}`).classList.toggle('hidden', t !== tab));
  }

  function updateModalSelectionPreview() {
    const parts = [];
    const tpl = modalSelectedShiftId ? appDb.templates.find(t => t.id === modalSelectedShiftId) : null;
    const customTitle = $('mCustomTitle').value.trim();
    const cs = parseTimeToMin($('mCustomStart').value);
    const ce = parseTimeToMin($('mCustomEnd').value);
    if (tpl) parts.push(`Zmiana: <strong>${escapeHtml(tpl.name)}</strong> (${fmtClock(tpl.startMinutes)}–${fmtClock(tpl.endMinutes)})`);
    else if (customTitle || (cs != null && ce != null)) parts.push(`Własna służba: <strong>${escapeHtml(customTitle || 'Służba')}</strong>${cs != null && ce != null ? ` (${fmtClock(cs)}–${fmtClock(ce)})` : ''}`);
    if (modalSelectedLeave && modalSelectedLeave !== 'NONE') {
      parts.push(`Urlop/Wolne: <strong>${escapeHtml((LEAVE_TYPES[modalSelectedLeave] || {}).label || modalSelectedLeave)}</strong>`);
    }
    const eH = Number($('mEarnedH').value) || 0;
    const tH = Number($('mTakenH').value) || 0;
    const pH = Number($('mPaidH').value) || 0;
    if (eH > 0) parts.push(`<span style="color:var(--red)">+${eH}h NG</span>`);
    if (tH > 0) parts.push(`<span style="color:var(--green)">-${tH}h odbiór</span>`);
    if (pH > 0) parts.push(`<span style="color:var(--gold)">${pH}h ekwiwalent</span>`);
    $('mSelectionPreview').innerHTML = parts.length > 0 ? `Wybrano: ${parts.join(' • ')}` : 'Brak wpisu na ten dzień (wybierz zmianę, urlop lub nadgodziny powyżej).';
  }

  function renderDayModalTiles() {
    $('mShiftTiles').innerHTML = appDb.templates.map(t => {
      const col = argbToCss(t.colorHex);
      const sel = modalSelectedShiftId === t.id;
      return `
        <button type="button" class="picker-tile ${sel ? 'selected' : ''}" data-pick-shift="${escapeHtml(t.id)}">
          <div class="pt-title"><span class="brush-dot" style="background:${col}"></span>${escapeHtml(t.name)}${sel ? ' ✓' : ''}</div>
          <div class="pt-sub">${fmtClock(t.startMinutes)}–${fmtClock(t.endMinutes)} • ${fmtHours(t.durationMinutes)}</div>
        </button>`;
    }).join('');
    $('mShiftTiles').querySelectorAll('[data-pick-shift]').forEach(btn => {
      btn.onclick = () => {
        const id = btn.getAttribute('data-pick-shift');
        modalSelectedShiftId = (modalSelectedShiftId === id) ? null : id;
        if (modalSelectedShiftId) {
          $('mCustomTitle').value = '';
          $('mCustomStart').value = '';
          $('mCustomEnd').value = '';
        }
        renderDayModalTiles();
        updateModalSelectionPreview();
      };
    });

    $('mLeaveTiles').innerHTML = Object.entries(LEAVE_TYPES).map(([k, v]) => {
      const sel = modalSelectedLeave === k;
      return `
        <button type="button" class="picker-tile ${sel ? 'selected' : ''}" data-pick-leave="${k}">
          <div class="pt-title"><span class="brush-dot" style="background:${v.color}"></span>${escapeHtml(v.badge || 'Brak')}${sel ? ' ✓' : ''}</div>
          <div class="pt-sub">${escapeHtml(v.label)}</div>
        </button>`;
    }).join('');
    $('mLeaveTiles').querySelectorAll('[data-pick-leave]').forEach(btn => {
      btn.onclick = () => {
        const k = btn.getAttribute('data-pick-leave');
        modalSelectedLeave = (modalSelectedLeave === k && k !== 'NONE') ? 'NONE' : k;
        if (modalSelectedLeave !== 'NONE') {
          modalSelectedShiftId = null;
        }
        if (modalSelectedLeave === 'OVERTIME_DAY_OFF') {
          $('mTakenH').value = '';
          if ($('mLeaveTakenH')) $('mLeaveTakenH').value = '';
        }
        renderDayModalTiles();
        updateModalSelectionPreview();
      };
    });
  }

  function openDayModal(iso, initialTab = 'shift') {
    editingDateIso = iso;
    const e = appDb.entriesMap[iso] || { dateIso: iso, shiftTemplateId: null, leaveType: 'NONE', overtimeEarnedMinutes: 0, overtimeTakenMinutes: 0, overtimePaidMinutes: 0, note: '' };
    const hol = polishHolidays(Number(iso.slice(0, 4)))[iso];
    const dObj = new Date(iso + 'T00:00:00');
    const dowNames = ['Niedziela', 'Poniedziałek', 'Wtorek', 'Środa', 'Czwartek', 'Piątek', 'Sobota'];
    $('modalDateTitle').textContent = `${fmtDisplayDate(iso)} (${dowNames[dObj.getDay()]})`;
    $('modalDateSub').textContent = hol ? `Święto: ${hol}` : 'Edycja wpisu służby, urlopu i nadgodzin';

    modalSelectedShiftId = e.shiftTemplateId || null;
    modalSelectedLeave = e.leaveType || 'NONE';

    $('mCustomTitle').value = e.customShiftTitle || '';
    $('mCustomStart').value = e.customShiftStartMinutes != null ? fmtClock(e.customShiftStartMinutes) : '';
    $('mCustomEnd').value = e.customShiftEndMinutes != null ? fmtClock(e.customShiftEndMinutes) : '';
    $('mCustomShiftBox').open = Boolean(e.customShiftTitle || e.customShiftStartMinutes != null);

    $('mEarnedH').value = e.overtimeEarnedMinutes ? (e.overtimeEarnedMinutes / 60) : '';
    const takenVal = e.overtimeTakenMinutes ? (e.overtimeTakenMinutes / 60) : '';
    $('mTakenH').value = takenVal;
    if ($('mLeaveTakenH')) $('mLeaveTakenH').value = takenVal;
    $('mPaidH').value = e.overtimePaidMinutes ? (e.overtimePaidMinutes / 60) : '';
    $('mNote').value = e.note || '';

    renderDayModalTiles();
    setDayModalTab(initialTab);
    updateModalSelectionPreview();
    $('dayModal').classList.remove('hidden');
  }

  function closeDayModal() {
    $('dayModal').classList.add('hidden');
    editingDateIso = null;
  }

  // ---------- ZDARZENIA ----------
  $('authThemeBtn').onclick = toggleTheme;
  $('appThemeBtn').onclick = toggleTheme;
  $('logoutWipeBtn').onclick = logoutAndWipe;

  let isWebRegisterMode = false;
  let qrPollTimer = null;
  let qrCountdownTimer = null;
  let qrActiveChannelId = null;

  function stopQrLoginPolling() {
    if (qrPollTimer) { clearInterval(qrPollTimer); qrPollTimer = null; }
    if (qrCountdownTimer) { clearInterval(qrCountdownTimer); qrCountdownTimer = null; }
    qrActiveChannelId = null;
  }

  function setAuthModeTab(tab) {
    $('tabCloudBtn').classList.toggle('active', tab === 'cloud');
    $('tabQrBtn').classList.toggle('active', tab === 'qr');
    $('tabFileBtn').classList.toggle('active', tab === 'file');
    $('cloudLoginForm').classList.toggle('hidden', tab !== 'cloud');
    $('qrLoginPanel').classList.toggle('hidden', tab !== 'qr');
    $('fileLoginPanel').classList.toggle('hidden', tab !== 'file');
    if (tab === 'qr') {
      startQrLoginFlow();
    } else {
      stopQrLoginPolling();
    }
  }

  $('tabCloudBtn').onclick = () => setAuthModeTab('cloud');
  $('tabQrBtn').onclick = () => setAuthModeTab('qr');
  $('tabFileBtn').onclick = () => setAuthModeTab('file');

  function updateLegacySp1Visibility() {
    const details = $('legacySp1Details');
    const wrap = $('legacySp1Wrap');
    const cb = $('legacySp1Checkbox');
    const modeWrap = $('legacySp1ModeWrap');
    if (!wrap || !cb) return;
    const isDefaultServer = !($('sbUrl') && $('sbUrl').value.trim()) ||
      $('sbUrl').value.trim().replace(/\/+$/, '').toLowerCase() === DEFAULT_SUPABASE_URL.toLowerCase();
    const show = !isWebRegisterMode && isDefaultServer;
    if (details) {
      details.classList.toggle('hidden', !show);
      if (!show) details.open = false;
    }
    wrap.classList.toggle('hidden', !show);
    if (!show) {
      cb.checked = false;
      wrap.style.borderColor = 'transparent';
    }
    if (modeWrap) {
      modeWrap.classList.toggle('hidden', !(show && cb.checked));
    }
  }

  function setCloudSubMode(registerMode) {
    isWebRegisterMode = registerMode;
    $('subSignInBtn').className = registerMode ? 'btn btn-outline btn-sm' : 'btn btn-primary btn-sm';
    $('subSignUpBtn').className = registerMode ? 'btn btn-primary btn-sm' : 'btn btn-outline btn-sm';
    $('sbPassConfirmWrap').classList.toggle('hidden', !registerMode);
    if ($('sbPass')) $('sbPass').setAttribute('autocomplete', registerMode ? 'new-password' : 'current-password');
    $('sbPassLabel').textContent = registerMode
      ? 'Hasło główne (min. 10 znaków — 1 hasło do konta i szyfrowania)'
      : 'Hasło główne (min. 10 znaków — SP2 600k)';
    $('cloudLoginBtn').textContent = registerMode ? 'Załóż konto i włącz auto-sync' : 'Zaloguj się i włącz auto-sync';
    updateLegacySp1Visibility();
  }
  $('subSignInBtn').onclick = () => setCloudSubMode(false);
  $('subSignUpBtn').onclick = () => setCloudSubMode(true);
  if ($('sbUrl')) $('sbUrl').addEventListener('input', updateLegacySp1Visibility);
  if ($('legacySp1Checkbox')) $('legacySp1Checkbox').addEventListener('change', updateLegacySp1Visibility);
  updateLegacySp1Visibility();

  function promptQrConfirmModal(verifiedEmail, sessionSasCode) {
    return new Promise((resolve) => {
      const modal = $('qrConfirmModal');
      $('qrConfirmEmail').textContent = verifiedEmail || '(nieznany e-mail)';
      $('qrConfirmSas').textContent = sessionSasCode;
      modal.classList.remove('hidden');

      const finish = (ok) => {
        modal.classList.add('hidden');
        $('qrConfirmEmail').textContent = '';
        $('qrConfirmSas').textContent = '';
        $('acceptQrConfirmBtn').onclick = null;
        $('rejectQrConfirmBtn').onclick = null;
        $('closeQrConfirmBtn').onclick = null;
        resolve(ok);
      };
      $('acceptQrConfirmBtn').onclick = () => finish(true);
      $('rejectQrConfirmBtn').onclick = () => finish(false);
      $('closeQrConfirmBtn').onclick = () => finish(false);
    });
  }

  async function startQrLoginFlow() {
    stopQrLoginPolling();
    const url = effectiveSupabaseUrl($('sbUrl').value);
    const anonKey = effectiveSupabaseKey($('sbKey').value);
    $('qrSvgHost').innerHTML = '<span style="color:#334155;font-size:12px">Generowanie szyfrowanego kodu QR...</span>';
    $('qrStatusText').textContent = 'Tworzenie bezpiecznego kanału QR (ECDH P-256 v3)...';
    $('qrStatusText').style.color = 'var(--primary)';

    try {
      const chanBytes = crypto.getRandomValues(new Uint8Array(16));
      const channelId = Array.from(chanBytes, b => b.toString(16).padStart(2, '0')).join('');
      // Efemeryczna, nieeksportowalna para kluczy ECDH P-256 (#1): obserwator ekranu NIE odszyfruje sesji!
      const pcKeyPair = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        ['deriveBits']
      );
      const pcPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pcKeyPair.publicKey));
      const pcPubB64Url = bytesToB64Url(pcPubRaw);
      const qrCodeText = `SLUZBAQR2:${channelId}:${pcPubB64Url}`;
      qrActiveChannelId = channelId;

      await supabaseCreateQrChannel(url, anonKey, channelId);
      $('qrSvgHost').innerHTML = generateQrSvg(qrCodeText);

      let secondsLeft = 115;
      $('qrStatusText').textContent = `Zeskanuj telefonem (ważny ${secondsLeft}s) — po skanie porównasz kod SAS i e-mail...`;
      qrCountdownTimer = setInterval(() => {
        secondsLeft--;
        if (secondsLeft <= 0) {
          stopQrLoginPolling();
          supabaseDeleteQrChannel(url, anonKey, channelId);
          $('qrStatusText').textContent = 'Kod QR wygasł — kliknij „Odśwież kod QR”.';
          $('qrStatusText').style.color = 'var(--red)';
        } else {
          $('qrStatusText').textContent = `Zeskanuj telefonem (ważny ${secondsLeft}s) — po skanie porównasz kod SAS i e-mail...`;
        }
      }, 1000);

      qrPollTimer = setInterval(async () => {
        if (qrActiveChannelId !== channelId) return;
        try {
          const row = await supabasePollQrChannel(url, anonKey, channelId);
          if (!row || !row.encrypted_session) return;
          stopQrLoginPolling();
          $('qrStatusText').textContent = 'Odebrano! Weryfikacja klucza ECDH v3 i konta...';
          $('qrStatusText').style.color = 'var(--green)';

          const { plainText, sessionSasCode } = await decryptQrEcdhHandoffPayload(
            row.encrypted_session,
            channelId,
            pcPubB64Url,
            pcKeyPair.privateKey
          );
          if (!row.alreadyClaimed) {
            await supabaseDeleteQrChannel(url, anonKey, channelId);
          }
          const payload = JSON.parse(plainText);
          if (!payload || !payload.accessToken || !payload.vaultPass) {
            throw new Error('Niekompletny pakiet sesji QR.');
          }
          // #4: Nigdy nie ufamy URL ani anonKey z pakietu QR — weryfikujemy token w /auth/v1/user na serwerze PC!
          const session = await supabaseFetchUser(url, anonKey, payload.accessToken, '');

          // #3 & #4: KRYTYCZNE — zanim otworzymy aplikację, wyświetlamy zweryfikowany e-mail z serwera
          // oraz kryptograficzny kod SAS ze wspólnego sekretu ECDH! Chroni przed podstawieniem konta atakującego!
          $('qrStatusText').textContent = `Porównaj kod SAS (${sessionSasCode}) i e-mail z telefonem...`;
          const confirmed = await promptQrConfirmModal(session.email, sessionSasCode);
          if (!confirmed) {
            payload.accessToken = '';
            payload.vaultPass = '';
            $('qrStatusText').textContent = 'Odrzucono logowanie QR — kliknij „Odśwież kod QR”, aby spróbować ponownie.';
            $('qrStatusText').style.color = 'var(--red)';
            return;
          }

          const snap = await supabasePullVault(url, anonKey, session);
          const keepInTab = $('qrKeepInTab').checked;
          if (!snap) {
            cloudCtx = { url, anonKey, session, vaultPass: payload.vaultPass, revision: 0, keepInTab };
            persistTabSessionIfAllowed();
            enterApp({ settings: {}, templates: DEFAULT_TEMPLATES, entries: [], deadlines: [] }, `✓ Zsynchronizowano • Nowe konto`);
          } else {
            const plainJson = await decryptBackupWithPassword(snap.encrypted_payload, payload.vaultPass);
            cloudCtx = { url, anonKey, session, vaultPass: payload.vaultPass, revision: Number(snap.revision || 1), keepInTab };
            persistTabSessionIfAllowed();
            enterApp(JSON.parse(plainJson), `✓ Zsynchronizowano • ${formatSyncClock()}`);
            showToast('appToast', `Zalogowano bezpiecznie kodem QR ECDH v3 (${session.email})! Auto-synchronizacja aktywna.`, 'ok');
          }
        } catch (err) {
          stopQrLoginPolling();
          $('qrStatusText').textContent = err.message || 'Błąd logowania QR — kliknij Odśwież.';
          $('qrStatusText').style.color = 'var(--red)';
        }
      }, 2000);
    } catch (err) {
      $('qrSvgHost').innerHTML = '<span style="color:#dc2626;font-size:12px;padding:10px">Błąd generowania QR</span>';
      $('qrStatusText').textContent = err.message || 'Nie udało się uruchomić parowania QR.';
      $('qrStatusText').style.color = 'var(--red)';
    }
  }

  $('qrRefreshBtn').onclick = () => startQrLoginFlow();

  // Opcjonalnie wczytaj zapamiętany e-mail i własny serwer (nigdy hasła!)
  try {
    const savedUrl = localStorage.getItem('sluzbapro_sb_url');
    const savedKey = localStorage.getItem('sluzbapro_sb_key');
    const savedEmail = localStorage.getItem('sluzbapro_sb_email');
    if (savedEmail) { $('sbEmail').value = savedEmail; $('rememberEndpoint').checked = true; }
    if (savedUrl && savedUrl !== DEFAULT_SUPABASE_URL) $('sbUrl').value = savedUrl;
    if (savedKey && savedKey !== DEFAULT_SUPABASE_ANON_KEY) $('sbKey').value = savedKey;
  } catch {}

  function promptGoogleVaultPasswordModal(email, hasExistingVault) {
    return new Promise((resolve) => {
      const modal = $('googleVaultModal');
      const passInput = $('googleVaultPassInput');
      const keepBox = $('googleVaultKeepInTab');
      const minLen = hasExistingVault ? 4 : 10;
      $('googleVaultTitle').textContent = hasExistingVault ? 'Odblokuj Sejf (Google)' : 'Ustaw Hasło Sejfu';
      $('googleVaultDesc').textContent = hasExistingVault
        ? `Zalogowano przez Google (${email}). Wpisz swoje Hasło Sejfu, aby odszyfrować grafik lokalnie:`
        : `Zalogowano przez Google (${email}). Ustaw silne Hasło Sejfu (min. 10 znaków) do lokalnego szyfrowania Twojego grafiku (PBKDF2 600k + AES-256-GCM):`;
      passInput.value = '';
      keepBox.checked = false; // F-07: Domyślnie wyłączone dla bezpieczeństwa na współdzielonych PC!
      modal.classList.remove('hidden');
      setTimeout(() => passInput.focus(), 40);

      const finish = (result) => {
        modal.classList.add('hidden');
        passInput.value = '';
        $('confirmGoogleVaultBtn').onclick = null;
        $('cancelGoogleVaultBtn').onclick = null;
        $('dismissGoogleVaultBtn').onclick = null;
        passInput.onkeydown = null;
        resolve(result);
      };

      const submit = () => {
        const val = passInput.value;
        if (!val || val.length < minLen) {
          showToast('authToast', `Hasło Sejfu musi mieć co najmniej ${minLen} znaków.`, 'err');
          return;
        }
        finish({ vaultPass: val, keepInTab: keepBox.checked });
      };

      $('confirmGoogleVaultBtn').onclick = submit;
      $('cancelGoogleVaultBtn').onclick = () => finish(null);
      $('dismissGoogleVaultBtn').onclick = () => finish(null);
      passInput.onkeydown = (e) => {
        if (e.key === 'Enter') { e.preventDefault(); submit(); }
        if (e.key === 'Escape') { e.preventDefault(); finish(null); }
      };
    });
  }

  // Czyszczenie wrażliwych danych z pamięci przy zamykaniu karty, jeśli użytkownik nie wybrał utrzymywania sesji
  window.addEventListener('beforeunload', () => {
    if (cloudCtx && !cloudCtx.keepInTab) {
      cloudCtx = null;
      appDb = null;
      try { sessionStorage.removeItem('sluzbapro_active_session'); } catch {}
    }
  });

  // Obsługa powrotu z logowania Google OAuth 2.0 PKCE (?code=...) ORAZ przywracanie sesji F5 (sessionStorage, TTL 8h)
  (async function handleBootAuth() {
    // 0) Odrzuć potencjalne wstrzyknięcie tokenu z hasha #access_token= (Login CSRF, #3)
    if (window.location.hash && window.location.hash.includes('access_token=')) {
      try { history.replaceState(null, '', window.location.pathname + window.location.search); } catch {}
      showToast('authToast', 'Odrzucono niezabezpieczony powrót OAuth (wymagane PKCE). Kliknij „Kontynuuj z Google” ponownie.', 'err');
      return;
    }

    // 1) Powrót z Google OAuth 2.0 PKCE (?code=...&sp_state=...)
    const searchParams = new URLSearchParams(window.location.search);
    const authCode = searchParams.get('code');
    if (authCode) {
      let codeVerifier = '';
      let expectedState = '';
      const returnedState = searchParams.get('sp_state') || '';
      try {
        codeVerifier = sessionStorage.getItem('sluzbapro_pkce_verifier') || '';
        expectedState = sessionStorage.getItem('sluzbapro_oauth_state') || '';
        sessionStorage.removeItem('sluzbapro_pkce_verifier');
        sessionStorage.removeItem('sluzbapro_oauth_state');
      } catch {}
      try { history.replaceState(null, '', window.location.pathname); } catch {}
      if (!codeVerifier || (expectedState && returnedState !== expectedState)) {
        showToast('authToast', 'Odrzucono nieoczekiwany powrót OAuth (niezgodny stan PKCE/state w tej karcie).', 'err');
        return;
      }
      const url = effectiveSupabaseUrl($('sbUrl').value);
      const anonKey = effectiveSupabaseKey($('sbKey').value);
      showToast('authToast', 'Weryfikacja konta Google (PKCE)...');
      try {
        const session = await supabaseExchangePkceCode(url, anonKey, authCode, codeVerifier);
        const snap = await supabasePullVault(url, anonKey, session);
        const modalRes = await promptGoogleVaultPasswordModal(session.email, !!snap);
        if (!modalRes) {
          showToast('authToast', 'Anulowano odblokowanie Sejfu Google.', 'err');
          return;
        }
        const { vaultPass, keepInTab } = modalRes;
        if (!snap) {
          cloudCtx = { url, anonKey, session, vaultPass, revision: 0, keepInTab };
          persistTabSessionIfAllowed();
          enterApp({ settings: {}, templates: DEFAULT_TEMPLATES, entries: [], deadlines: [] }, `✓ Google • Nowe konto`);
          showToast('appToast', `Połączono konto Google (${session.email})!`, 'ok');
        } else {
          const plainJson = await decryptBackupWithPassword(snap.encrypted_payload, vaultPass);
          cloudCtx = { url, anonKey, session, vaultPass, revision: Number(snap.revision || 1), keepInTab };
          persistTabSessionIfAllowed();
          enterApp(JSON.parse(plainJson), `✓ Zsynchronizowano • ${formatSyncClock()}`);
          showToast('appToast', `Odszyfrowano konto Google (${session.email})! Auto-sync aktywny.`, 'ok');
        }
        return;
      } catch (err) {
        showToast('authToast', err.message || 'Błąd logowania Google (PKCE).', 'err');
        return;
      }
    }

    // 2) Opcjonalne przywrócenie sesji bieżącej karty po F5 (z twardym TTL 8h i bez refreshToken, H13)
    try {
      const raw = sessionStorage.getItem('sluzbapro_active_session');
      if (!raw) return;
      const saved = JSON.parse(raw);
      if (!saved || !saved.url || !saved.anonKey || !saved.session || !saved.vaultPass) return;
      if (!saved.savedAt || (Date.now() - Number(saved.savedAt)) > TAB_SESSION_MAX_TTL_MS) {
        sessionStorage.removeItem('sluzbapro_active_session');
        return;
      }
      $('keepSessionInTab').checked = true;
      showToast('authToast', 'Przywracanie aktywnej sesji...');
      const session = saved.session;
      const snap = await supabasePullVault(saved.url, saved.anonKey, session);
      if (!snap || !snap.encrypted_payload) return;
      const plainJson = await decryptBackupWithPassword(snap.encrypted_payload, saved.vaultPass);
      cloudCtx = {
        url: saved.url,
        anonKey: saved.anonKey,
        session,
        vaultPass: saved.vaultPass,
        revision: Number(snap.revision || 1),
        keepInTab: true
      };
      persistTabSessionIfAllowed();
      enterApp(JSON.parse(plainJson), `✓ Zsynchronizowano • ${formatSyncClock()}`);
    } catch {
      try { sessionStorage.removeItem('sluzbapro_active_session'); } catch {}
      showToast('authToast', '');
    }
  })();

  $('googleLoginBtn').onclick = async () => {
    const base = effectiveSupabaseUrl($('sbUrl').value);
    if (window.location.protocol === 'file:') {
      showToast('authToast', 'Logowanie przez Google działa przez adres https:// (np. Twoją zakładkę na GitHub Pages).', 'err');
      return;
    }
    try {
      const { verifier, challenge } = await generatePkcePair();
      const stateBytes = crypto.getRandomValues(new Uint8Array(24));
      const oauthState = bytesToB64Url(stateBytes);
      try {
        sessionStorage.setItem('sluzbapro_pkce_verifier', verifier);
        sessionStorage.setItem('sluzbapro_oauth_state', oauthState);
      } catch {
        showToast('authToast', 'Ta przeglądarka blokuje sessionStorage — logowanie Google wymaga włączonej pamięci karty.', 'err');
        return;
      }
      const redirectTo = `${window.location.origin}${window.location.pathname}?sp_state=${encodeURIComponent(oauthState)}`;
      window.location.href =
        `${base}/auth/v1/authorize?provider=google` +
        `&redirect_to=${encodeURIComponent(redirectTo)}` +
        `&code_challenge=${encodeURIComponent(challenge)}` +
        `&code_challenge_method=s256`;
    } catch (err) {
      showToast('authToast', err.message || 'Nie udało się zainicjować PKCE.', 'err');
    }
  };

  $('cloudLoginForm').onsubmit = async (ev) => {
    ev.preventDefault();
    const url = effectiveSupabaseUrl($('sbUrl').value);
    const anonKey = effectiveSupabaseKey($('sbKey').value);
    const email = $('sbEmail').value.trim();
    const pass = $('sbPass').value;
    const passConfirm = $('sbPassConfirm').value;
    const keepInTab = $('keepSessionInTab').checked;
    const isDefaultServer = url.toLowerCase() === DEFAULT_SUPABASE_URL.toLowerCase();
    const useLegacyMode = !isWebRegisterMode && Boolean($('legacySp1Checkbox') && $('legacySp1Checkbox').checked);
    const legacyVariant = (useLegacyMode && $('legacySp1ModeSelect')) ? $('legacySp1ModeSelect').value : 'sp1';

    if (!email || !email.includes('@')) {
      showToast('authToast', 'Podaj poprawny adres e-mail.', 'err');
      return;
    }
    if (isWebRegisterMode) {
      if (pass.length < 10) { showToast('authToast', 'Hasło nowego konta musi mieć co najmniej 10 znaków.', 'err'); return; }
      if (pass !== passConfirm) { showToast('authToast', 'Hasła nie są identyczne.', 'err'); return; }
    } else {
      if (useLegacyMode && !isDefaultServer) {
        showToast('authToast', 'Tryb migracji starszego konta jest dozwolony wyłącznie na domyślnym serwerze SłużbaPro.', 'err');
        return;
      }
      const minLen = useLegacyMode ? 6 : 10;
      if (pass.length < minLen) {
        if (!useLegacyMode && isDefaultServer && $('legacySp1Wrap')) {
          $('legacySp1Wrap').style.borderColor = 'var(--gold)';
        }
        showToast('authToast', useLegacyMode
          ? 'Hasło starszego konta musi mieć co najmniej 6 znaków.'
          : 'Hasło musi mieć co najmniej 10 znaków. Jeśli Twoje konto było założone przed v2.9 (krótsze hasło), zaznacz poniżej „Starsze konto sprzed v2.9”.', 'err');
        return;
      }
    }

    try {
      if ($('rememberEndpoint').checked) {
        localStorage.setItem('sluzbapro_sb_email', email);
        if ($('sbUrl').value.trim()) localStorage.setItem('sluzbapro_sb_url', $('sbUrl').value.trim());
        else localStorage.removeItem('sluzbapro_sb_url');
        if ($('sbKey').value.trim()) localStorage.setItem('sluzbapro_sb_key', $('sbKey').value.trim());
        else localStorage.removeItem('sluzbapro_sb_key');
      } else {
        localStorage.removeItem('sluzbapro_sb_url');
        localStorage.removeItem('sluzbapro_sb_key');
        localStorage.removeItem('sluzbapro_sb_email');
      }
    } catch {}

    $('cloudLoginBtn').disabled = true;
    showToast('authToast', isWebRegisterMode
      ? 'Tworzenie zaszyfrowanego konta (PBKDF2 600k)...'
      : (useLegacyMode ? 'Logowanie starszego konta i migracja do SP2 (600k)...' : 'Logowanie i odszyfrowywanie danych (SP2 600k)...'));
    try {
      if (isWebRegisterMode) {
        // #5: Nowe konta używają wyłącznie V2 (SP2_, 600 000 iteracji PBKDF2-SHA256 + NFKC)
        const derived = await deriveSinglePasswordKeysV2(email, pass);
        const reg = await supabaseSignUp(url, anonKey, email, derived.authPassword);
        if (reg.emailConfirmationRequired || !reg.session) {
          showToast('authToast', `Konto utworzone! Kliknij link potwierdzający wysłany na ${email}, a potem zaloguj się.`, 'ok');
          setCloudSubMode(false);
          return;
        }
        cloudCtx = { url, anonKey, session: reg.session, vaultPass: derived.vaultPassphrase, revision: 0, keepInTab };
        persistTabSessionIfAllowed();
        enterApp({ settings: {}, templates: DEFAULT_TEMPLATES, entries: [], deadlines: [] }, `✓ Auto-sync aktywny • Nowe konto`);
        await syncWebWithCloud({ silent: true, pushIfDirty: true });
        showToast('appToast', `Konto utworzone i zaszyfrowane (PBKDF2 600k + AES-256-GCM)! Zaloguj się tym samym e-mailem i hasłem w telefonie.`, 'ok');
        return;
      }

      // LOGOWANIE v2.9.4 (#1, #2): Zero-Knowledge!
      // Domyślne logowanie wysyła WYŁĄCZNIE SP2_ (600k).
      // Starsze konta (SP1 lub najstarsze pre-v2.5) logują się WYŁĄCZNIE po jawnym zaznaczeniu przez użytkownika i tylko na domyślnym serwerze!
      const derivedV2 = pass.length >= 10 ? await deriveSinglePasswordKeysV2(email, pass) : null;
      const derivedV1 = useLegacyMode ? await deriveSinglePasswordKeys(email, pass) : null;
      const authVerifier = !useLegacyMode
        ? derivedV2.authPassword
        : (legacyVariant === 'pre_sp1' && isDefaultServer ? pass : derivedV1.authPassword);
      const primaryVaultPass = !useLegacyMode
        ? derivedV2.vaultPassphrase
        : (legacyVariant === 'pre_sp1' ? pass : derivedV1.vaultPassphrase);
      const derivedV2ForMigration = (useLegacyMode && derivedV2) ? derivedV2 : null;

      let session;
      try {
        session = await supabaseSignIn(url, anonKey, email, authVerifier);
      } catch (signErr) {
        const msg = String(signErr && signErr.message || '');
        if (/400|Nieprawidłowy e-mail lub hasło/i.test(msg) && isDefaultServer) {
          if (!useLegacyMode) {
            if ($('legacySp1Details')) $('legacySp1Details').open = true;
            if ($('legacySp1Wrap')) $('legacySp1Wrap').style.borderColor = 'var(--gold)';
            throw new Error('Nieprawidłowy e-mail/hasło lub konto nie zostało jeszcze zmigrowane do SP2 (600k). Jeśli zakładałeś konto przed v2.9, zaznacz poniżej opcję „Zaloguj starsze konto” i kliknij Zaloguj ponownie.');
          } else if (legacyVariant === 'sp1') {
            throw new Error('Logowanie trybem SP1 (v2.5–v2.8) nie powiodło się. Jeśli zakładałeś konto w najstarszej wersji (przed v2.5), zmień wersję konta poniżej na „Najstarsze konto (sprzed v2.5)” i kliknij Zaloguj ponownie.');
          }
        }
        throw signErr;
      }

      const snap = await supabasePullVault(url, anonKey, session);

      if (!snap || !snap.encrypted_payload) {
        const expectedRev = snap ? Number(snap.revision || 0) : 0;
        let activeVaultPass = primaryVaultPass;
        let migrated = false;
        if (derivedV2ForMigration) {
          try {
            await supabaseUpdateAuthPassword(url, anonKey, session, derivedV2ForMigration.authPassword);
            activeVaultPass = derivedV2ForMigration.vaultPassphrase;
            migrated = true;
          } catch {}
        }
        if ($('legacySp1Checkbox')) $('legacySp1Checkbox').checked = false;
        if ($('legacySp1Details')) $('legacySp1Details').open = false;
        updateLegacySp1Visibility();
        cloudCtx = { url, anonKey, session, vaultPass: activeVaultPass, revision: expectedRev, keepInTab };
        persistTabSessionIfAllowed();
        enterApp({ settings: {}, templates: DEFAULT_TEMPLATES, entries: [], deadlines: [] }, `✓ Auto-sync aktywny • Nowe konto`);
        showToast('appToast', migrated
          ? 'Połączono i zmigrowano konto do SP2 (600k)! Kolejne logowania bez opcji migracji.'
          : 'Połączono z chmurą! Każda zmiana w kalendarzu będzie zapisywać się automatycznie.', 'ok');
      } else {
        // W trybie migracji sprawdzamy lokalnie wszystkie możliwe klucze sejfu (V2 po przerwanej migracji, SP1 lub stare hasło)
        const candidates = [...new Set([
          derivedV2ForMigration && derivedV2ForMigration.vaultPassphrase,
          primaryVaultPass,
          derivedV1 && derivedV1.vaultPassphrase,
          useLegacyMode ? pass : null
        ].filter(Boolean))];
        let matchedVaultPass = null;
        let plainJson = null;
        for (const cand of candidates) {
          try {
            plainJson = await decryptBackupWithPassword(snap.encrypted_payload, cand);
            matchedVaultPass = cand;
            break;
          } catch {}
        }
        if (!matchedVaultPass) {
          const legacyPass = prompt('Zalogowano! Twoje konto było wcześniej szyfrowane osobnym Hasłem Sejfu — wpisz je teraz:', '');
          if (!legacyPass) throw new Error('Anulowano odszyfrowanie Sejfu.');
          plainJson = await decryptBackupWithPassword(snap.encrypted_payload, legacyPass);
          matchedVaultPass = legacyPass;
        }

        let activeVaultPass = matchedVaultPass;
        let finalRev = Number(snap.revision || 1);
        let migratedToV2 = false;
        let vaultUpgradedAuthPending = false;
        if (useLegacyMode && derivedV2ForMigration) {
          // Atomowa, odporna na awarie migracja SP1 -> SP2 (K4):
          // 1) Najpierw szyfrujemy i zapisujemy sejf kluczem SP2 (CAS) — po udanym pushu ZAWSZE zapisujemy finalRev i V2 vaultPass!
          // 2) Dopiero w osobnym try/catch aktualizujemy hasło konta PUT /auth/v1/user.
          let pushed = null;
          try {
            const reEncV2 = await encryptBackupWithPassword(plainJson, derivedV2ForMigration.vaultPassphrase);
            pushed = await supabasePushVault(url, anonKey, session, reEncV2, finalRev + 1, finalRev);
          } catch (pushErr) {
            console.warn('Migracja sejfu SP2 odroczona:', pushErr);
          }
          if (pushed) {
            activeVaultPass = derivedV2ForMigration.vaultPassphrase;
            finalRev = Number(pushed.revision || (finalRev + 1));
            try {
              await supabaseUpdateAuthPassword(url, anonKey, session, derivedV2ForMigration.authPassword);
              migratedToV2 = true;
            } catch (authErr) {
              vaultUpgradedAuthPending = true;
              console.warn('Sejf już V2, ale aktualizacja hasła auth odroczona:', authErr);
            }
          }
        }
        if ($('legacySp1Checkbox')) $('legacySp1Checkbox').checked = false;
        if ($('legacySp1Details')) $('legacySp1Details').open = false;
        if ($('legacySp1Wrap')) $('legacySp1Wrap').style.borderColor = 'transparent';
        updateLegacySp1Visibility();

        cloudCtx = { url, anonKey, session, vaultPass: activeVaultPass, revision: finalRev, keepInTab };
        persistTabSessionIfAllowed();
        enterApp(JSON.parse(plainJson), `✓ Zsynchronizowano • ${formatSyncClock()}`);
        showToast('appToast', migratedToV2
          ? 'Zmigrowano konto do SP2 (600k) i odszyfrowano dane! Kolejne logowania już normalnie (bez opcji migracji).'
          : (vaultUpgradedAuthPending
              ? 'Sejf ulepszono do SP2 (600k) i zsynchronizowano. Przy kolejnym logowaniu dokończymy aktualizację hasła.'
              : (useLegacyMode
                  ? 'Zalogowano starsze konto i odszyfrowano dane! Auto-synchronizacja aktywna.'
                  : 'Zalogowano i odszyfrowano dane (SP2 600k)! Auto-synchronizacja z telefonem aktywna.')), 'ok');
      }
    } catch (err) {
      showToast('authToast', err.message || 'Błąd połączenia z chmurą.', 'err');
    } finally {
      $('cloudLoginBtn').disabled = false;
    }
  };

  $('openLocalFileBtn').onclick = async () => {
    const file = $('localFileInput').files[0];
    if (!file) { showToast('authToast', 'Wybierz plik .json z dysku.', 'err'); return; }
    if (file.size > 10 * 1024 * 1024) { showToast('authToast', 'Plik przekracza limit 10 MB.', 'err'); return; }
    try {
      const raw = await file.text();
      const parsed = JSON.parse(raw.replace(/^\uFEFF/, ''));
      let plainObj = parsed;
      if (parsed.format === 'SLUZBAPRO_ENC_BACKUP_V1') {
        const pass = $('localFilePass').value;
        if (!pass) { showToast('authToast', 'Ten plik jest zaszyfrowany — wpisz hasło kopii powyżej.', 'err'); return; }
        const decrypted = await decryptBackupWithPassword(raw, pass);
        plainObj = JSON.parse(decrypted);
      }
      cloudCtx = null;
      enterApp(plainObj, `Plik lokalny: ${file.name}`);
    } catch (err) {
      showToast('authToast', err.message || 'Nie udało się wczytać pliku.', 'err');
    }
  };

  $('openDemoBtn').onclick = () => {
    const now = new Date();
    const y = now.getFullYear(), m = String(now.getMonth() + 1).padStart(2, '0');
    cloudCtx = null;
    enterApp({
      schemaVersion: 1,
      settings: { dailyNormHours: 8, serviceYears: 12, officerAge: 36, baseVacationDays: 26, carryoverVacationDays: 3, openingOvertimeMinutes: 600, monthlySalaryBrutto: 7200, darkTheme: true },
      templates: DEFAULT_TEMPLATES,
      entries: [
        { dateIso: `${y}-${m}-01`, shiftTemplateId: 's_730_1530', overtimeEarnedMinutes: 300, note: 'Zabezpieczenie' },
        { dateIso: `${y}-${m}-02`, shiftTemplateId: 's_730_1530' },
        { dateIso: `${y}-${m}-03`, shiftTemplateId: 's_7_15' },
        { dateIso: `${y}-${m}-04`, shiftTemplateId: 's_730_1530', overtimeTakenMinutes: 180, note: 'Odbiór 3h' },
        { dateIso: `${y}-${m}-07`, shiftTemplateId: 's_12_20' },
        { dateIso: `${y}-${m}-08`, shiftTemplateId: 's_22_6' },
        { dateIso: `${y}-${m}-15`, leaveType: 'VACATION_CARRYOVER', note: '1/3 zaległy' },
        { dateIso: `${y}-${m}-16`, leaveType: 'VACATION_CURRENT' },
        { dateIso: `${y}-${m}-17`, leaveType: 'VACATION_CURRENT' }
      ],
      deadlines: [
        { id: 'demo_1', title: 'Badania okresowe (MSWiA)', category: 'MEDICAL', dueDateIso: `${y}-${m}-28`, notes: 'Gabinet 12', completed: false },
        { id: 'demo_2', title: 'Test sprawności fizycznej', category: 'FITNESS', dueDateIso: `${y + 1}-03-15`, notes: '', completed: false }
      ]
    }, 'Tryb Demo (podgląd Windows)');
  };

  // Nawigacja 5 zakładek (1:1 jak na Androidzie)
  document.querySelectorAll('.nav-pill').forEach(btn => {
    btn.onclick = () => {
      document.querySelectorAll('.nav-pill').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      const target = btn.getAttribute('data-tab');
      ['calendar', 'reports', 'overtime', 'deadlines', 'settings'].forEach(t => {
        $(`tab-${t}`).classList.toggle('hidden', t !== target);
      });
    };
  });

  // Okresy w zakładce Ewidencja
  document.querySelectorAll('.rep-period-btn').forEach(btn => {
    btn.onclick = () => {
      activeReportPeriod = btn.getAttribute('data-period') || 'MONTH';
      renderReports();
    };
  });

  $('prevMonthBtn').onclick = () => {
    activeMonth--;
    if (activeMonth < 0) { activeMonth = 11; activeYear--; }
    renderAll();
  };
  $('nextMonthBtn').onclick = () => {
    activeMonth++;
    if (activeMonth > 11) { activeMonth = 0; activeYear++; }
    renderAll();
  };
  $('todayBtn').onclick = () => {
    const n = new Date();
    activeYear = n.getFullYear();
    activeMonth = n.getMonth();
    renderAll();
  };

  // Szybkie wstawianie (pędzel 1-klik) + Cofnij
  $('toggleQuickPaintBtn').onclick = () => {
    quickPaintOpen = !quickPaintOpen;
    if (!quickPaintOpen) activeBrush = null;
    else if (!activeBrush && appDb && appDb.templates.length > 0) {
      activeBrush = { type: 'shift', id: appDb.templates[0].id };
    }
    renderQuickPaintBar();
  };
  $('undoBatchBtn').onclick = () => {
    if (!undoEntriesSnapshot || !appDb) return;
    appDb.entriesMap = undoEntriesSnapshot;
    undoEntriesSnapshot = null;
    $('undoBatchBtn').classList.add('hidden');
    renderAll();
    markDirtyHint();
    showToast('appToast', 'Cofnięto ostatnią zbiorczą zmianę.', 'ok');
  };

  // Generator rotacji zmian
  $('openRotationBtn').onclick = () => {
    $('rotStart').value = `${activeYear}-${String(activeMonth + 1).padStart(2, '0')}-01`;
    $('rotDays').value = new Date(activeYear, activeMonth + 1, 0).getDate();
    $('rotationModal').classList.remove('hidden');
  };
  $('closeRotModalBtn').onclick = () => $('rotationModal').classList.add('hidden');
  $('cancelRotBtn').onclick = () => $('rotationModal').classList.add('hidden');

  function findOrCreateTpl(id, name, startMin, endMin, durMin, colorHex) {
    let found = appDb.templates.find(t => t.id === id || t.name === name);
    if (!found) {
      found = { id, name, startMinutes: startMin, endMinutes: endMin, durationMinutes: durMin, colorHex };
      appDb.templates.push(found);
    }
    return found.id;
  }

  $('applyRotBtn').onclick = () => {
    if (!appDb) return;
    const preset = $('rotPreset').value;
    const startStr = $('rotStart').value;
    const days = Math.min(180, Math.max(1, Number($('rotDays').value) || 30));
    const keepLeaves = $('rotKeepLeaves').checked;
    if (!startStr) return;

    saveUndoSnapshot();
    const startDate = new Date(startStr + 'T00:00:00');
    const id719 = findOrCreateTpl('s_7_19', '7-19', 7 * 60, 19 * 60, 12 * 60, 0xFF0284C7);
    const id197 = findOrCreateTpl('s_19_7', '19-7', 19 * 60, 7 * 60, 12 * 60, 0xFF6D28D9);
    const id614 = findOrCreateTpl('s_6_14', '6-14', 6 * 60, 14 * 60, 8 * 60, 0xFF0284C7);
    const id1422 = findOrCreateTpl('s_14_22', '14-22', 14 * 60, 22 * 60, 8 * 60, 0xFFD946EF);
    const id226 = findOrCreateTpl('s_22_6', '22-6', 22 * 60, 6 * 60, 8 * 60, 0xFF7C3AED);
    const id730 = findOrCreateTpl('s_730_1530', '7:30-15:30', 450, 930, 480, 0xFF1E88E5);
    const id715 = findOrCreateTpl('s_7_15', '7-15', 420, 900, 480, 0xFF2196F3);

    let applied = 0;
    for (let i = 0; i < days; i++) {
      const d = addDays(startDate, i);
      const iso = isoDate(d);
      const existing = appDb.entriesMap[iso];
      if (keepLeaves && existing && existing.leaveType && existing.leaveType !== 'NONE') continue;

      let chosenId = null;
      if (preset === '12_DNWW') {
        const seq = [id719, id197, null, null];
        chosenId = seq[i % seq.length];
      } else if (preset === '8_123WW') {
        const seq = [id614, id1422, id226, null, null];
        chosenId = seq[i % seq.length];
      } else if (preset === 'MON_FRI_730' || preset === 'MON_FRI_7') {
        const dow = d.getDay();
        const hols = polishHolidays(d.getFullYear());
        if (dow >= 1 && dow <= 5 && !hols[iso]) {
          chosenId = preset === 'MON_FRI_730' ? id730 : id715;
        }
      }
      if (chosenId) {
        const prev = existing || { dateIso: iso, leaveType: 'NONE', overtimeEarnedMinutes: 0, overtimeTakenMinutes: 0, overtimePaidMinutes: 0, note: '' };
        appDb.entriesMap[iso] = Object.assign({}, prev, { shiftTemplateId: chosenId });
        applied++;
      }
    }
    $('rotationModal').classList.add('hidden');
    renderAll();
    markDirtyHint();
    showToast('appToast', `Wstawiono rotację (${applied} służb). W razie potrzeby kliknij „↶ Cofnij”.`, 'ok');
  };

  // Pod-zakładki i szybkie pigułki w Modalu Dnia
  document.querySelectorAll('.picker-tab').forEach(btn => {
    btn.onclick = () => setDayModalTab(btn.getAttribute('data-mtab'));
  });
  ['mCustomTitle', 'mCustomStart', 'mCustomEnd', 'mEarnedH', 'mTakenH', 'mPaidH'].forEach(id => {
    $(id).oninput = () => {
      if (id.startsWith('mCustom') && $(id).value) {
        modalSelectedShiftId = null;
        renderDayModalTiles();
      }
      if (id === 'mTakenH') {
        if ($('mLeaveTakenH')) $('mLeaveTakenH').value = $('mTakenH').value;
        if (Number($('mTakenH').value) > 0 && modalSelectedLeave === 'OVERTIME_DAY_OFF') {
          modalSelectedLeave = 'NONE';
          renderDayModalTiles();
        }
      }
      updateModalSelectionPreview();
    };
  });
  if ($('mLeaveTakenH')) {
    $('mLeaveTakenH').oninput = () => {
      $('mTakenH').value = $('mLeaveTakenH').value;
      if (Number($('mLeaveTakenH').value) > 0 && modalSelectedLeave === 'OVERTIME_DAY_OFF') {
        modalSelectedLeave = 'NONE';
        renderDayModalTiles();
      }
      updateModalSelectionPreview();
    };
  }
  document.querySelectorAll('[data-set-leave-taken]').forEach(btn => {
    btn.onclick = () => {
      const val = Number(btn.getAttribute('data-set-leave-taken')) || 0;
      const strVal = val > 0 ? String(val) : '';
      $('mTakenH').value = strVal;
      if ($('mLeaveTakenH')) $('mLeaveTakenH').value = strVal;
      if (val > 0 && modalSelectedLeave === 'OVERTIME_DAY_OFF') {
        modalSelectedLeave = 'NONE';
        renderDayModalTiles();
      }
      updateModalSelectionPreview();
    };
  });
  document.querySelectorAll('[data-add-earned]').forEach(btn => {
    btn.onclick = () => {
      const add = Number(btn.getAttribute('data-add-earned')) || 0;
      $('mEarnedH').value = (Number($('mEarnedH').value) || 0) + add;
      updateModalSelectionPreview();
    };
  });
  document.querySelectorAll('[data-add-taken]').forEach(btn => {
    btn.onclick = () => {
      const add = Number(btn.getAttribute('data-add-taken')) || 0;
      const nextVal = (Number($('mTakenH').value) || 0) + add;
      $('mTakenH').value = nextVal;
      if ($('mLeaveTakenH')) $('mLeaveTakenH').value = nextVal;
      if (nextVal > 0 && modalSelectedLeave === 'OVERTIME_DAY_OFF') {
        modalSelectedLeave = 'NONE';
        renderDayModalTiles();
      }
      updateModalSelectionPreview();
    };
  });
  document.querySelectorAll('[data-note-chip]').forEach(btn => {
    btn.onclick = () => {
      const tag = btn.getAttribute('data-note-chip');
      const cur = $('mNote').value.trim();
      $('mNote').value = cur ? (cur.includes(tag) ? cur : `${cur}; ${tag}`) : tag;
    };
  });

  // Zapis dnia (szablon + własne godziny + urlop + NG + notatka)
  $('closeDayModalBtn').onclick = closeDayModal;
  $('cancelDayBtn').onclick = closeDayModal;
  $('clearDayBtn').onclick = () => {
    if (!editingDateIso) return;
    delete appDb.entriesMap[editingDateIso];
    closeDayModal();
    renderAll();
    markDirtyHint();
  };
  $('saveDayBtn').onclick = () => {
    if (!editingDateIso) return;
    const prev = appDb.entriesMap[editingDateIso] || { dateIso: editingDateIso };
    const customTitle = $('mCustomTitle').value.trim();
    const cs = parseTimeToMin($('mCustomStart').value);
    const ce = parseTimeToMin($('mCustomEnd').value);
    let customDur = null;
    if (cs != null && ce != null) {
      customDur = ce > cs ? (ce - cs) : (1440 - cs + ce);
    }
    const next = Object.assign({}, prev, {
      dateIso: editingDateIso,
      shiftTemplateId: modalSelectedShiftId || null,
      customShiftTitle: modalSelectedShiftId ? '' : customTitle,
      customShiftStartMinutes: modalSelectedShiftId ? null : cs,
      customShiftEndMinutes: modalSelectedShiftId ? null : ce,
      customShiftDurationMinutes: modalSelectedShiftId ? null : customDur,
      leaveType: modalSelectedLeave || 'NONE',
      overtimeEarnedMinutes: Math.max(0, Math.round((Number($('mEarnedH').value) || 0) * 60)),
      overtimeTakenMinutes: Math.max(0, Math.round((Number($('mTakenH').value) || 0) * 60)),
      overtimePaidMinutes: Math.max(0, Math.round((Number($('mPaidH').value) || 0) * 60)),
      note: $('mNote').value.trim()
    });
    appDb.entriesMap[editingDateIso] = next;
    closeDayModal();
    renderAll();
    markDirtyHint();
  };

  // Nadgodziny: + Dopisz NG dzisiaj & 1-klik Wypłać i wyzeruj saldo
  $('otAddTodayBtn').onclick = () => openDayModal(isoDate(new Date()), 'ot');
  $('otPayoutResetBtn').onclick = () => {
    const bal = globalOvertimeBalanceMin(appDb);
    if (bal <= 0) return;
    if (!confirm(`Rozliczyć całe saldo (${fmtHours(bal)}) jako wypłacony ekwiwalent i wyzerować licznik NG?`)) return;
    const todayIso = isoDate(new Date());
    const cur = appDb.entriesMap[todayIso] || { dateIso: todayIso, leaveType: 'NONE', overtimeEarnedMinutes: 0, overtimeTakenMinutes: 0, overtimePaidMinutes: 0, note: '' };
    cur.overtimePaidMinutes = (cur.overtimePaidMinutes || 0) + bal;
    cur.note = cur.note ? `${cur.note}; Wypłata ekwiwalentu — wyzerowanie salda` : 'Wypłata ekwiwalentu — wyzerowanie salda';
    appDb.entriesMap[todayIso] = cur;
    renderAll();
    showToast('appToast', `Rozliczono ${fmtHours(bal)} jako ekwiwalent. Saldo NG = 0h.`, 'ok');
    markDirtyHint();
  };

  // Ustawienia: zapis parametrów Ustawy o Policji + dodawanie szablonu zmiany
  $('saveSettingsBtn').onclick = () => {
    if (!appDb) return;
    const addRaw = $('setAddVacOverride').value.trim();
    const rateRaw = $('setManualRate').value.trim();
    appDb.settings = Object.assign({}, appDb.settings, {
      serviceYears: Math.max(0, Math.min(50, Number($('setServiceYears').value) || 0)),
      officerAge: Math.max(18, Math.min(75, Number($('setOfficerAge').value) || 35)),
      baseVacationDays: Math.max(0, Math.min(60, Number($('setBaseVac').value) || 26)),
      carryoverVacationDays: Math.max(0, Math.min(60, Number($('setCarryVac').value) || 0)),
      additionalVacationManualOverride: addRaw === '' ? null : Math.max(0, Math.min(30, Number(addRaw) || 0)),
      dailyNormHours: Math.max(4, Math.min(24, Number($('setDailyNorm').value) || 8)),
      openingOvertimeMinutes: Math.round((Number($('setOpeningOt').value) || 0) * 60),
      monthlySalaryBrutto: Math.max(0, Math.min(50000, Number($('setSalaryBrutto').value) || 6500)),
      manualHourlyRate: rateRaw === '' ? null : Math.max(0, Math.min(1000, Number(rateRaw) || 0))
    });
    renderAll();
    markDirtyHint();
    showToast('appToast', 'Zapisano parametry Ustawy o Policji (synchronizacja w tle).', 'ok');
  };

  $('saveMoreSettingsBtn').onclick = () => {
    if (!appDb) return;
    const accentHexStr = $('setAccentColor').value || '#38bdf8';
    const holidayHexStr = $('setHolidayColor').value || '#f87171';
    appDb.settings = Object.assign({}, appDb.settings, {
      dateFormatPattern: $('setDateFormat').value || 'dd-MM-yyyy',
      weekStartsOnSunday: $('setWeekStart').value === 'sun',
      use24HourClock: $('setClockFormat').value !== '12h',
      accentColorHex: hexCssToArgbLong(accentHexStr),
      holidayColorHex: hexCssToArgbLong(holidayHexStr),
      showHolidayNamesInCells: $('setShowHolidays').checked,
      calendarShowNotes: $('setShowNotes').checked,
      calendarShiftDisplayMode: Number($('setShiftDisplayMode').value) || 0,
      calendarExtraDisplayMode: Number($('setExtraDisplayMode').value) || 0,
      calendarOtherMonthsMode: Number($('setOtherMonthsMode').value) || 0,
      todayIndicatorStyle: Number($('setTodayIndicator').value) || 0
    });
    applyAccentColor(accentHexStr);
    renderAll();
    markDirtyHint();
    showToast('appToast', 'Zastosowano opcje wyświetlania i wyglądu.', 'ok');
  };

  $('settingsThemeBtn').onclick = () => $('appThemeBtn').click();
  $('settingsSyncBtn').onclick = () => {
    const syncBtn = $('cloudSyncNowBtn');
    if (syncBtn && !syncBtn.classList.contains('hidden')) {
      syncBtn.click();
    } else {
      showToast('appToast', 'Synchronizacja w chmurze dostępna po zalogowaniu na konto.', 'info');
    }
  };
  document.querySelectorAll('#tab-settings details.accordion-card').forEach(acc => {
    acc.addEventListener('toggle', () => {
      if (!acc.open) return;
      document.querySelectorAll('#tab-settings details.accordion-card').forEach(other => {
        if (other !== acc && other.open) other.open = false;
      });
    });
  });

  $('addTemplateBtn').onclick = () => {
    if (!appDb) return;
    const name = $('newTplName').value.trim();
    const startMin = parseTimeToMin($('newTplStart').value);
    const endMin = parseTimeToMin($('newTplEnd').value);
    if (!name || startMin == null || endMin == null) {
      showToast('appToast', 'Podaj nazwę oraz godziny rozpoczęcia i zakończenia szablonu.', 'err');
      return;
    }
    const durMin = endMin > startMin ? (endMin - startMin) : (1440 - startMin + endMin);
    appDb.templates.push({
      id: 'tpl_' + Date.now().toString(36),
      name,
      startMinutes: startMin,
      endMinutes: endMin,
      durationMinutes: durMin,
      colorHex: hexCssToArgbLong($('newTplColor').value)
    });
    $('newTplName').value = '';
    renderAll();
    markDirtyHint();
    showToast('appToast', `Dodano szablon zmiany „${name}”.`, 'ok');
  };

  // Terminarz modal
  $('addDeadlineBtn').onclick = () => {
    $('dlTitle').value = '';
    $('dlDate').value = isoDate(addDays(new Date(), 14));
    $('dlNotes').value = '';
    $('deadlineModal').classList.remove('hidden');
  };
  $('closeDlModalBtn').onclick = () => $('deadlineModal').classList.add('hidden');
  $('cancelDlBtn').onclick = () => $('deadlineModal').classList.add('hidden');
  $('saveDlBtn').onclick = () => {
    const title = $('dlTitle').value.trim();
    const due = $('dlDate').value;
    if (!title || !due) return;
    appDb.deadlines.push({
      id: 'dl_' + Date.now().toString(36),
      title,
      category: $('dlCat').value,
      dueDateIso: due,
      notes: $('dlNotes').value.trim(),
      completed: false
    });
    $('deadlineModal').classList.add('hidden');
    renderDeadlines();
    markDirtyHint();
  };

  // Ręczne wymuszenie synchronizacji (1 klik)
  $('cloudSyncNowBtn').onclick = () => {
    syncWebWithCloud({ silent: false, pushIfDirty: true });
  };

  // Eksport zaszyfrowanej kopii JSON (kompatybilnej z Androidem!)
  $('exportEncBtn').onclick = async () => {
    if (!appDb) return;
    const pass = prompt('Podaj silne hasło do zaszyfrowania kopii JSON (min. 8 znaków, PBKDF2 600k) lub zostaw puste dla zwykłego JSON:', cloudCtx ? cloudCtx.vaultPass : '');
    if (pass === null) return;
    if (pass.trim().length > 0 && pass.trim().length < 8) {
      showToast('appToast', 'Hasło szyfrowania kopii musi mieć co najmniej 8 znaków (lub zostaw puste).', 'err');
      return;
    }
    try {
      const plain = serializeDbToAndroidJson(appDb);
      const content = pass.trim().length >= 8 ? await encryptBackupWithPassword(plain, pass.trim()) : plain;
      const blob = new Blob([content], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `SluzbaPro_Backup_${isoDate(new Date())}.json`;
      a.click();
      URL.revokeObjectURL(a.href);
      showToast('appToast', pass.trim().length >= 8 ? 'Zapisano zaszyfrowaną kopię JSON (AES-256-GCM, 600k).' : 'Zapisano kopię JSON.', 'ok');
    } catch (err) {
      showToast('appToast', err.message || 'Błąd eksportu.', 'err');
    }
  };

  // Eksport CSV (Excel) z ochroną Formula Injection
  $('exportCsvBtn').onclick = () => {
    if (!appDb) return;
    const safeCell = (v) => {
      let s = String(v ?? '').replace(/[\r\n;]+/g, ' ').trim();
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
      return s;
    };
    const tplById = Object.fromEntries(appDb.templates.map(t => [t.id, t]));
    const rows = ['Data;Zmiana;Urlop/Wolne;Wypracowane NG [h];Odebrane NG [h];Ekwiwalent [h];Notatka'];
    Object.values(appDb.entriesMap)
      .sort((a, b) => a.dateIso.localeCompare(b.dateIso))
      .forEach(e => {
        const tpl = e.shiftTemplateId ? tplById[e.shiftTemplateId] : null;
        const shiftStr = tpl ? `${tpl.name} (${fmtClock(tpl.startMinutes)}-${fmtClock(tpl.endMinutes)})` : (e.customShiftTitle || '');
        const lvStr = (e.leaveType && e.leaveType !== 'NONE') ? ((LEAVE_TYPES[e.leaveType] || {}).label || e.leaveType) : '';
        rows.push([
          e.dateIso,
          safeCell(shiftStr),
          safeCell(lvStr),
          (e.overtimeEarnedMinutes || 0) / 60,
          (e.overtimeTakenMinutes || 0) / 60,
          (e.overtimePaidMinutes || 0) / 60,
          safeCell(e.note || '')
        ].join(';'));
      });
    const blob = new Blob(['\uFEFF' + rows.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `SluzbaPro_Ewidencja_${activeYear}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast('appToast', 'Wyeksportowano ewidencję do pliku CSV (Excel).', 'ok');
  };
})();
