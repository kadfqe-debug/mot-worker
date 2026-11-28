// pow-worker.js
// ✅ ملف Worker مستقل لحل PoW بالتوازي الحقيقي (thread منفصل لكل جزء من المجال)
// لازم يُستضاف على رابط HTTPS حقيقي (مثلاً raw.githubusercontent.com) لأنه
// CSP تبع accurate.mot.gov.sy هو: script-src 'self' 'unsafe-inline' https:
// وهاد ما بيسمح بـ blob: ولا chrome-extension:، بس بيسمح بأي رابط https: فعلي.

self.onmessage = async (ev) => {
    const { salt, challenge, start, end, id } = ev.data;
    const enc = new TextEncoder();
    const BATCH = 5000;
    try {
        for (let s = start; s <= end; s += BATCH) {
            const e = Math.min(end, s + BATCH - 1);
            const jobs = [];
            for (let n = s; n <= e; n++)
                jobs.push(crypto.subtle.digest("SHA-256", enc.encode(salt + n)).then(h => [n, h]));
            for (const [n, h] of await Promise.all(jobs)) {
                const b = new Uint8Array(h);
                let hex = "";
                for (let i = 0; i < b.length; i++) hex += b[i].toString(16).padStart(2, "0");
                if (hex === challenge) { self.postMessage({ id, found: true, n }); return; }
            }
        }
        self.postMessage({ id, found: false });
    } catch (err) {
        self.postMessage({ id, error: String(err) });
    }
};
