/* Email Spoof Checker for learners - runs fully in the browser, no network. */
(function () {
  "use strict";

  // ---------- Sample emails ----------
  const SAMPLES = {
    spoofed: [
      "Return-Path: <bounce@mail-secure-alerts.com>",
      "Received: from mail-secure-alerts.com (mail-secure-alerts.com [185.220.101.47])",
      "\tby mx1.example-corp.net (Postfix) with ESMTP id 3F9A21",
      "\tfor <you@example-corp.net>; Mon, 21 Dec 2026 09:14:02 +0000",
      "Received: from localhost (localhost [127.0.0.1])",
      "\tby mail-secure-alerts.com with ESMTPA id ABA123",
      "\tfor <you@example-corp.net>; Mon, 21 Dec 2026 09:13:40 +0000",
      "Authentication-Results: mx1.example-corp.net;",
      "\tspf=fail (sender IP is 185.220.101.47) smtp.mailfrom=mail-secure-alerts.com;",
      "\tdkim=fail (bad signature) header.d=paypal.com;",
      "\tdmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=paypal.com",
      "From: \"PayPal Service\" <service@paypal.com>",
      "Reply-To: \"PayPal Recovery\" <recover@mail-secure-alerts.com>",
      "To: <you@example-corp.net>",
      "Subject: Your account has been limited",
      "Date: Mon, 21 Dec 2026 09:13:38 +0000",
      "Message-ID: <20261221091338.ABA123@mail-secure-alerts.com>",
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=\"UTF-8\"",
      "",
      "Dear customer,",
      "",
      "Your account is limited. Verify your details in 24 hours at http://paypal-secure-login.example/verify",
      "",
      "Thank you.",
    ].join("\r\n"),

    suspicious: [
      "Return-Path: <bounce-9921@emails.news-platform.io>",
      "Received: from outbound.news-platform.io (outbound.news-platform.io [198.51.100.23])",
      "\tby mx2.example-corp.net (Postfix) with ESMTPS id 77C1D4",
      "\tfor <you@example-corp.net>; Mon, 21 Dec 2026 14:02:11 +0000",
      "Authentication-Results: mx2.example-corp.net;",
      "\tspf=softfail (domain of transitioning bounce-9921@emails.news-platform.io does not designate 198.51.100.23 as permitted sender) smtp.mailfrom=emails.news-platform.io;",
      "\tdkim=none;",
      "\tdmarc=none (p=NONE sp=NONE dis=NONE) header.from=example-corp.net",
      "From: \"Example Corp Updates\" <no-reply@example-corp.net>",
      "Reply-To: \"Example Corp Marketing\" <marketing@news-platform.io>",
      "To: <you@example-corp.net>",
      "Subject: December news and offers",
      "Date: Mon, 21 Dec 2026 14:02:09 +0000",
      "Message-ID: <77C1D4.20261221140209@emails.news-platform.io>",
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=\"UTF-8\"",
      "",
      "Hello,",
      "",
      "See our December offers. This email was sent by our marketing partner.",
    ].join("\r\n"),

    genuine: [
      "Return-Path: <noreply@notifications.github.com>",
      "Received: from out1.notifications.github.com (out1.notifications.github.com [140.82.112.10])",
      "\tby mx1.example-corp.net (Postfix) with ESMTPS id 9AB77C",
      "\tfor <you@example-corp.net>; Mon, 21 Dec 2026 16:30:05 +0000",
      "Received: from smtp.github.com (smtp.github.com [140.82.112.11])",
      "\tby out1.notifications.github.com with ESMTPS id 55CD21",
      "\tfor <you@example-corp.net>; Mon, 21 Dec 2026 16:29:58 +0000",
      "Authentication-Results: mx1.example-corp.net;",
      "\tspf=pass (sender IP is 140.82.112.10) smtp.mailfrom=notifications.github.com;",
      "\tdkim=pass (2048-bit key) header.d=github.com header.i=@github.com header.b=\"XyZ12345\";",
      "\tdmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=github.com",
      "From: \"GitHub\" <noreply@github.com>",
      "Reply-To: \"GitHub\" <noreply@github.com>",
      "To: <you@example-corp.net>",
      "Subject: [GitHub] A new sign-in to your account",
      "Date: Mon, 21 Dec 2026 16:29:55 +0000",
      "Message-ID: <55CD21.20261221162955@github.com>",
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=\"UTF-8\"",
      "",
      "Hi,",
      "",
      "A new sign-in to your account happened from a known device.",
    ].join("\r\n"),
  };

  // Escape text before it goes into an HTML string.
  function esc(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ---------- Parsing ----------

  function splitHeaderBlock(raw) {
    if (typeof raw !== "string") return "";
    const normalized = raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const idx = normalized.indexOf("\n\n");
    return idx === -1 ? normalized : normalized.slice(0, idx);
  }

  // Returns [{ name, value }] with header names lowercased, folded lines joined.
  function parseHeaders(raw) {
    const block = splitHeaderBlock(raw);
    const headers = [];
    for (const line of block.split("\n")) {
      if (line === "") continue;
      if (/^[ \t]/.test(line) && headers.length > 0) {
        headers[headers.length - 1].value += " " + line.trim();
        continue;
      }
      const colon = line.indexOf(":");
      if (colon <= 0) continue;
      headers.push({
        name: line.slice(0, colon).trim().toLowerCase(),
        value: line.slice(colon + 1).trim(),
      });
    }
    return headers;
  }

  function values(headers, name) {
    return headers.filter((h) => h.name === name).map((h) => h.value);
  }

  // Pull the first address from a header value. Returns { address, domain, display }.
  function parseAddress(value) {
    if (!value) return null;
    const angle = value.match(/<([^>]*)>/);
    const address = (angle ? angle[1] : value.split(",")[0]).trim().replace(/^<|>$/g, "");
    if (!address) return null;
    const at = address.lastIndexOf("@");
    if (at === -1) return { address, domain: "", display: (angle ? value.slice(0, value.indexOf("<")) : "").trim().replace(/^"|"$/g, "") };
    const domain = address.slice(at + 1).trim().toLowerCase().replace(/[.;,>\s]+$/g, "");
    const display = angle ? value.slice(0, value.indexOf("<")).trim().replace(/^"|"$/g, "") : "";
    return { address: address.toLowerCase(), domain, display };
  }

  // Same org if the domains are equal or one is a subdomain of the other.
  function sameOrgDomain(a, b) {
    if (!a || !b) return false;
    return a === b || a.endsWith("." + b) || b.endsWith("." + a);
  }

  // Read SPF / DKIM / DMARC results from Authentication-Results headers.
  function readAuthResults(headers) {
    const out = { spf: null, dkim: null, dmarc: null, source: null, headerFrom: null, mailfrom: null, dkimDomain: null };
    const ars = values(headers, "authentication-results");
    for (const ar of ars) {
      out.source = out.source || ar;
      const spfSeg = ar.match(/\bspf\s*=\s*[a-z]+[^;]*/i);
      if (!out.spf) {
        const m = ar.match(/\bspf\s*=\s*([a-z]+)/i);
        if (m) out.spf = m[1].toLowerCase();
      }
      if (!out.mailfrom && spfSeg) {
        const mf = spfSeg[0].match(/smtp\.mailfrom\s*=\s*<?([a-z0-9.-]+\.[a-z]{2,})/i) ||
          spfSeg[0].match(/domain of\s+\S+@([a-z0-9.-]+\.[a-z]{2,})/i);
        if (mf) out.mailfrom = mf[1].toLowerCase().replace(/[.;,>\s]+$/g, "");
      }
      const dkimSeg = ar.match(/\bdkim\s*=\s*[a-z]+[^;]*/i);
      if (!out.dkim) {
        const m = ar.match(/\bdkim\s*=\s*([a-z]+)/i);
        if (m) out.dkim = m[1].toLowerCase();
      }
      if (!out.dkimDomain && dkimSeg) {
        const hd = dkimSeg[0].match(/header\.d\s*=\s*([a-z0-9.-]+\.[a-z]{2,})/i);
        if (hd) out.dkimDomain = hd[1].toLowerCase().replace(/[.;,>\s]+$/g, "");
      }
      if (!out.dmarc) {
        const m = ar.match(/\bdmarc\s*=\s*([a-z]+)/i);
        if (m) out.dmarc = m[1].toLowerCase();
        const fromMatch = ar.match(/header\.from\s*=\s*([a-z0-9.-]+\.[a-z]{2,})/i);
        if (fromMatch) out.headerFrom = fromMatch[1].toLowerCase();
      }
    }
    // Fallback: a Received-SPF header gives an SPF result too.
    if (!out.spf) {
      const rspf = values(headers, "received-spf")[0];
      if (rspf) {
        const m = rspf.match(/^\s*([a-z]+)/i);
        if (m) {
          out.spf = m[1].toLowerCase();
          out.source = out.source || rspf;
        }
      }
    }
    return out;
  }

  // Pull the "from <host>" of each Received header, top to bottom.
  function readReceivedChain(headers) {
    const hops = values(headers, "received").map((v) => {
      const m = v.match(/\bfrom\s+([^\s(;]+)/i);
      return { from: m ? m[1].toLowerCase().replace(/[.;]+$/, "") : null };
    });
    return hops;
  }

  // ---------- Checks ----------

  const AUTH_MEANING = {
    spf: "SPF is a list that says which servers may send mail for a domain. If the result is not pass, the sending server is not approved by the domain.",
    dkim: "DKIM is a digital signature on the message. If the result is not pass, the signature is wrong, missing, or was not checked.",
    dmarc: "DMARC tells the receiving server what to do when SPF or DKIM fails. It also makes sure the domain in the From line is the real sender.",
  };

  function authCheck(kind, result) {
    const name = kind.toUpperCase();
    const meaning = AUTH_MEANING[kind];
    if (!result) {
      return {
        status: "warn",
        name: name + " check",
        title: name + " result not found",
        text: "The tool found no <code>" + name.toLowerCase() + "=</code> result in the Authentication-Results header. The email may be missing it, or the header was removed.",
        meaning: meaning + " Missing results mean you cannot trust the sender yet.",
      };
    }
    if (result === "pass") {
      return {
        status: "pass",
        name: name + " check",
        title: name + " passed",
        text: "The header shows <code>" + name.toLowerCase() + "=pass</code>.",
        meaning: meaning + " A pass means this check agreed the email is real.",
      };
    }
    if (result === "fail" || result === "softfail" || result === "permerror") {
      return {
        status: "fail",
        name: name + " check",
        title: name + " failed (" + result + ")",
        text: "The header shows <code>" + name.toLowerCase() + "=" + result + "</code>.",
        meaning: meaning + (result === "softfail"
          ? " A softfail means the server is probably not allowed, but the domain did not say so with full strength."
          : " This is a strong sign that the sender is not who it claims to be."),
      };
    }
    // none, neutral, temperror, etc.
    return {
      status: "warn",
      name: name + " check",
      title: name + " gave no clear answer (" + result + ")",
      text: "The header shows <code>" + name.toLowerCase() + "=" + result + "</code>.",
      meaning: meaning + " With no pass, you cannot confirm the sender.",
    };
  }

  function mismatchCheck(name, aLabel, a, bLabel, b) {
    if (!a || !a.domain || !b || !b.domain) {
      return {
        status: "info",
        name: name,
        title: "Not enough data to compare",
        text: "One of the two addresses is missing or empty, so this check was skipped.",
        meaning: "An empty Return-Path often means the message is a bounce. It is not proof of spoofing by itself.",
      };
    }
    if (sameOrgDomain(a.domain, b.domain)) {
      return {
        status: "pass",
        name: name,
        title: "Domains match",
        text: aLabel + " is <code>" + esc(a.address) + "</code> and " + bLabel + " is <code>" + esc(b.address) + "</code>.",
        meaning: "The two domains match, so this does not look like a mismatch.",
      };
    }
    return {
      status: "warn",
      name: name,
      title: "Domains do not match",
      text: aLabel + " is <code>" + esc(a.address) + "</code> (" + esc(a.domain) + ") but " + bLabel + " is <code>" + esc(b.address) + "</code> (" + esc(b.domain) + ").",
      meaning: "The person who reads the email sees the " + aLabel + " address. Replies and errors go to a different domain. Real companies often use a separate sending domain, so this alone is not proof. It is a warning sign when the mail checks also fail.",
    };
  }

  function displayNameCheck(from, fromRaw) {
    if (!from || !from.domain) {
      return {
        status: "info",
        name: "Display name check",
        title: "No From address found",
        text: "The tool could not read a From address.",
        meaning: "Without a From address, the tool cannot check the visible name.",
      };
    }
    if (!from.display) {
      return {
        status: "pass",
        name: "Display name check",
        title: "No separate display name",
        text: "The From header shows only the address <code>" + esc(from.address) + "</code>.",
        meaning: "There is no friendly name that could hide the real address.",
      };
    }
    const token = from.display.match(/([a-z0-9-]+(?:\.[a-z0-9-]+)+|[a-z0-9-]+@[a-z0-9.-]+)/i);
    if (token) {
      const shown = token[1].toLowerCase().replace(/^.*@/, "");
      if (!sameOrgDomain(shown, from.domain)) {
        return {
          status: "warn",
          name: "Display name check",
          title: "Display name shows a different domain",
          text: "The visible name is <code>" + esc(from.display) + "</code> but the real address ends in <code>" + esc(from.domain) + "</code>.",
          meaning: "The name you see contains " + esc(shown) + ". The address is the part in angle brackets. Attackers put a trusted domain in the name and their own domain in the address.",
        };
      }
    }
    return {
      status: "pass",
      name: "Display name check",
      title: "Display name is normal",
      text: "The From header is from <code>" + esc(from.address) + "</code> with the name \"" + esc(from.display) + "\".",
      meaning: "The visible name does not hide a different domain.",
    };
  }

  function receivedCheck(headers, from, chain) {
    if (chain.length === 0) {
      return {
        status: "warn",
        name: "Received headers",
        title: "No Received headers found",
        text: "A real email normally has at least one Received header.",
        meaning: "Received headers are notes added by each mail server as the message travels. With no notes, you cannot see where the email came from.",
      };
    }
    const firstHop = chain[chain.length - 1];
    const fromHost = firstHop.from || "(unknown)";
    if (!fromHost || fromHost === "(unknown)" || firstHop.from === "localhost") {
      return {
        status: "warn",
        name: "Received headers",
        title: "First mail hop looks odd",
        text: "The oldest Received header says the message came from <code>" + esc(fromHost) + "</code>. There are " + chain.length + " Received header" + (chain.length === 1 ? "" : "s") + ".",
        meaning: "The oldest Received header is the first server that handled the mail. A name like localhost or no name at all is unusual for a normal sender.",
      };
    }
    if (from && from.domain && !sameOrgDomain(hostDomain(fromHost), from.domain)) {
      return {
        status: "warn",
        name: "Received headers",
        title: "First mail hop does not match the From domain",
        text: "The oldest Received header says the message came from <code>" + esc(fromHost) + "</code>, but the From domain is <code>" + esc(from.domain) + "</code>. There are " + chain.length + " Received headers.",
        meaning: "The oldest Received header is the first server that handled the mail. It is usually owned by the sender. A different host can be normal when a company uses a mail provider.",
      };
    }
    return {
      status: "pass",
      name: "Received headers",
      title: "Received chain looks normal",
      text: "The tool found " + chain.length + " Received header" + (chain.length === 1 ? "" : "s") + ". The oldest says the mail came from <code>" + esc(fromHost) + "</code>.",
      meaning: "Received headers are notes added by each mail server as the message travels. The oldest one shows the first server. Here it fits the From domain.",
    };
  }

  function hostDomain(host) {
    const h = (host || "").toLowerCase();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.startsWith("[")) return "";
    const parts = h.split(".").filter(Boolean);
    if (parts.length <= 2) return h;
    return parts.slice(-2).join(".");
  }

  // DMARC needs SPF or DKIM to pass for the same domain as the From header.
  function alignmentCheck(auth, from) {
    const name = "Domain alignment";
    if (!from || !from.domain) {
      return {
        status: "info",
        name: name,
        title: "No From domain found",
        text: "The tool could not read a From domain, so it could not compare SPF and DKIM to it.",
        meaning: "Without a From domain, the tool cannot check if the mail checks line up with the sender.",
      };
    }
    const spfDomain = auth.mailfrom || "";
    const dkimDomain = auth.dkimDomain || "";
    if (!spfDomain && !dkimDomain) {
      return {
        status: "warn",
        name: name,
        title: "No sender domain found to compare",
        text: "The Authentication-Results header does not name the SPF sending domain or the DKIM signing domain. The From domain is <code>" + esc(from.domain) + "</code>.",
        meaning: "For DMARC to pass, SPF or DKIM must pass and match the From domain. With no domain named in the header, you cannot see if they line up.",
      };
    }
    const spfAligned = !!spfDomain && sameOrgDomain(spfDomain, from.domain);
    const dkimAligned = !!dkimDomain && sameOrgDomain(dkimDomain, from.domain);
    const spfOk = spfAligned && auth.spf === "pass";
    const dkimOk = dkimAligned && auth.dkim === "pass";

    const parts = [];
    if (spfDomain) {
      parts.push("SPF was checked for <code>" + esc(spfDomain) + "</code>" + (spfAligned ? " (matches the From domain)" : " (does not match)") + ".");
    }
    if (dkimDomain) {
      parts.push("DKIM is signed for <code>" + esc(dkimDomain) + "</code>" + (dkimAligned ? " (matches the From domain)" : " (does not match)") + ".");
    }
    const text = "The From domain is <code>" + esc(from.domain) + "</code>. " + parts.join(" ");

    if (spfOk || dkimOk) {
      const which = spfOk && dkimOk ? "SPF and DKIM both line up" : spfOk ? "SPF lines up" : "DKIM lines up";
      return {
        status: "pass",
        name: name,
        title: "Sending domain lines up with the From domain",
        text: text,
        meaning: which + " with the From domain. That is what DMARC looks for. This part looks normal.",
      };
    }
    return {
      status: "warn",
      name: name,
      title: "Sender checks do not line up with the From domain",
      text: text,
      meaning: "For DMARC to pass, SPF or DKIM must pass for the same domain as the From header. Here neither one does. A company can use a separate sending domain on purpose, so read this with the other checks.",
    };
  }

  const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy", "s.id"];

  function bodyText(raw) {
    const normalized = String(raw || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const idx = normalized.indexOf("\n\n");
    return idx === -1 ? "" : normalized.slice(idx + 2);
  }

  function linksCheck(raw, from) {
    const name = "Links in body";
    const body = bodyText(raw);
    const hosts = [];
    const urls = [];
    const re = /https?:\/\/[^\s"'<>()]+/gi;
    let m;
    while ((m = re.exec(body))) {
      const url = m[0].replace(/[.,;:!?]+$/, "");
      urls.push(url);
      const hm = url.match(/^https?:\/\/([^/?#]+)/i);
      if (hm) {
        const host = hm[1].toLowerCase().replace(/^[^@]*@/, "").replace(/:\d+$/, "").replace(/^www\./, "");
        if (host && hosts.indexOf(host) === -1) hosts.push(host);
      }
    }
    if (urls.length === 0) {
      return {
        status: "pass",
        name: name,
        title: "No links in the body",
        text: "The tool found no web links in the body text.",
        meaning: "Fewer links mean fewer chances to land on a fake login page. This email has no links.",
      };
    }
    if (!from || !from.domain) {
      return {
        status: "info",
        name: name,
        title: "Links found, but no From domain to compare",
        text: "The body has " + urls.length + " link" + (urls.length === 1 ? "" : "s") + ". Hosts: <code>" + esc(hosts.slice(0, 4).join(", ")) + "</code>.",
        meaning: "Without a From domain, the tool cannot tell if the links belong to the sender.",
      };
    }
    const offDomain = hosts.filter((h) => !sameOrgDomain(h, from.domain));
    const shortHosts = hosts.filter((h) => SHORTENERS.indexOf(hostDomain(h)) !== -1);
    if (offDomain.length === 0 && shortHosts.length === 0) {
      return {
        status: "pass",
        name: name,
        title: "Body links use the From domain",
        text: "All " + urls.length + " link" + (urls.length === 1 ? "" : "s") + " go to <code>" + esc(hosts.join(", ")) + "</code>, which matches the From domain <code>" + esc(from.domain) + "</code>.",
        meaning: "The links lead to the same organization as the sender address. That is normal.",
      };
    }
    const reasons = [];
    if (offDomain.length) {
      reasons.push("different domain" + (offDomain.length === 1 ? "" : "s") + ": <code>" + esc(offDomain.join(", ")) + "</code>");
    }
    if (shortHosts.length) reasons.push("link shortener: <code>" + esc(shortHosts.join(", ")) + "</code>");
    return {
      status: "warn",
      name: name,
      title: "Body links do not match the From domain",
      text: "The body has " + urls.length + " link" + (urls.length === 1 ? "" : "s") + ". The From domain is <code>" + esc(from.domain) + "</code>, but the links go to " + reasons.join(" and ") + ".",
      meaning: "The address says one company, but the links lead somewhere else. A link shortener also hides the real site. Do not click. Hover over a link first to see where it really goes.",
    };
  }

  // ---------- Analysis ----------

  function analyze(raw) {
    const headers = parseHeaders(raw);
    if (headers.length === 0) {
      return { error: "No email headers found. Paste the raw email text, starting with lines like From: or Received:." };
    }
    const fromRaw = values(headers, "from")[0] || "";
    const replyRaw = values(headers, "reply-to")[0] || "";
    const returnRaw = values(headers, "return-path")[0] || "";
    const auth = readAuthResults(headers);
    const from = parseAddress(fromRaw);
    const replyTo = parseAddress(replyRaw);
    const returnPath = parseAddress(returnRaw);
    const chain = readReceivedChain(headers);

    const checks = [
      authCheck("spf", auth.spf),
      authCheck("dkim", auth.dkim),
      authCheck("dmarc", auth.dmarc),
      mismatchCheck("From vs Reply-To", "From", from, "Reply-To", replyTo),
      mismatchCheck("From vs Return-Path", "From", from, "Return-Path", returnPath),
      displayNameCheck(from, fromRaw),
      alignmentCheck(auth, from),
      linksCheck(raw, from),
      receivedCheck(headers, from, chain),
    ];

    const fails = checks.filter((c) => c.status === "fail").length;
    const warns = checks.filter((c) => c.status === "warn").length;
    const spfBad = auth.spf === "fail" || auth.spf === "softfail" || auth.spf === "permerror";
    const dkimBad = auth.dkim === "fail" || auth.dkim === "permerror";
    const dmarcBad = auth.dmarc === "fail";

    let verdict;
    if (dmarcBad || (spfBad && dkimBad) || fails >= 2) {
      verdict = {
        key: "bad",
        label: "Likely spoofed",
        icon: "!",
        reason: buildReason(checks, "This email failed the checks that prove a sender is real. Treat it as fake until you confirm it another way."),
      };
    } else if (fails >= 1 || warns >= 1) {
      verdict = {
        key: "warn",
        label: "Suspicious",
        icon: "?",
        reason: buildReason(checks, "Some checks did not pass, or the addresses do not match. Be careful. Do not click links or open files until you confirm with the sender."),
      };
    } else {
      verdict = {
        key: "ok",
        label: "Looks genuine",
        icon: "\u2713",
        reason: "SPF, DKIM and DMARC passed, and the addresses agree. The sender domain looks real. Still think before you click.",
      };
    }

    const summary = [
      { key: "From", value: from ? from.address + (from.domain ? "  (" + from.domain + ")" : "") : "(not found)" },
      { key: "Reply-To", value: replyTo ? replyTo.address : "(none)" },
      { key: "Return-Path", value: returnPath ? returnPath.address : "(none)" },
      { key: "From domain", value: from && from.domain ? from.domain : "(not found)" },
      { key: "SPF", value: auth.spf || "not found" },
      { key: "DKIM", value: auth.dkim || "not found" },
      { key: "DMARC", value: auth.dmarc || "not found" },
    ];

    return { verdict, checks, summary, headerCount: headers.length };
  }

  function buildReason(checks, base) {
    const failed = checks.filter((c) => c.status === "fail").map((c) => c.name);
    const warned = checks.filter((c) => c.status === "warn").map((c) => c.name);
    const parts = [];
    if (failed.length) parts.push("Failed: " + failed.join(", ") + ".");
    if (warned.length) parts.push("Warnings: " + warned.join(", ") + ".");
    parts.push(base);
    return parts.join(" ");
  }

  // ---------- UI ----------

  const input = document.getElementById("raw-input");
  const checkBtn = document.getElementById("check-btn");
  const clearBtn = document.getElementById("clear-btn");
  const errorEl = document.getElementById("input-error");
  const resultEl = document.getElementById("result");
  const verdictEl = document.getElementById("verdict");
  const verdictIcon = document.getElementById("verdict-icon");
  const verdictLabel = document.getElementById("verdict-label");
  const verdictReason = document.getElementById("verdict-reason");
  const summaryEl = document.getElementById("summary");
  const checksEl = document.getElementById("checks");
  const fileInput = document.getElementById("file-input");
  const downloadBtn = document.getElementById("download-btn");
  let lastResult = null;

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Check text uses a small set of <code> tags from trusted local code only.
  function safeNote(html) {
    return String(html);
  }

  function render(data) {
    verdictEl.className = "verdict is-" + data.verdict.key;
    verdictIcon.textContent = data.verdict.icon;
    verdictLabel.textContent = data.verdict.label;
    verdictReason.textContent = data.verdict.reason;

    summaryEl.innerHTML = "";
    for (const row of data.summary) {
      const div = document.createElement("div");
      div.className = "summary-row";
      const k = document.createElement("span");
      k.className = "summary-key";
      k.textContent = row.key;
      const v = document.createElement("span");
      v.className = "summary-val";
      v.textContent = row.value;
      div.appendChild(k);
      div.appendChild(v);
      summaryEl.appendChild(div);
    }

    checksEl.innerHTML = "";
    for (const c of data.checks) {
      const li = document.createElement("li");
      li.className = "check " + c.status;
      const head = document.createElement("div");
      head.className = "check-head";
      const name = document.createElement("span");
      name.className = "check-name";
      name.textContent = c.name;
      const badge = document.createElement("span");
      badge.className = "badge " + c.status;
      badge.textContent = c.status === "pass" ? "Pass" : c.status === "warn" ? "Warning" : c.status === "fail" ? "Fail" : "Info";
      head.appendChild(name);
      head.appendChild(badge);
      li.appendChild(head);

      const p1 = document.createElement("p");
      p1.innerHTML = safeNote(c.text);
      const p2 = document.createElement("p");
      p2.className = "meaning";
      p2.innerHTML = "What it means: " + safeNote(c.meaning);
      li.appendChild(p1);
      li.appendChild(p2);
      checksEl.appendChild(li);
    }

    lastResult = data;
    downloadBtn.disabled = false;
    resultEl.hidden = false;
    resultEl.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function stripTags(html) {
    return String(html).replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"');
  }

  function buildReport(data) {
    const lines = [];
    lines.push("Email Spoof Check Report");
    lines.push("");
    lines.push("Verdict: " + data.verdict.label);
    lines.push("Reason: " + data.verdict.reason);
    lines.push("Generated (UTC): " + new Date().toISOString().slice(0, 19) + "Z");
    lines.push("");
    lines.push("Summary:");
    for (const row of data.summary) {
      lines.push("  " + row.key + ": " + row.value);
    }
    lines.push("");
    lines.push("Checks (" + data.checks.length + "):");
    for (const c of data.checks) {
      const label = c.status === "pass" ? "PASS" : c.status === "warn" ? "WARNING" : c.status === "fail" ? "FAIL" : "INFO";
      lines.push("");
      lines.push("[" + label + "] " + c.name + " - " + c.title);
      lines.push("  " + stripTags(c.text));
      lines.push("  What it means: " + stripTags(c.meaning));
    }
    lines.push("");
    lines.push("This report is a learning aid. It reads only the text you pasted. It is not proof.");
    lines.push("");
    return lines.join("\n");
  }

  function runCheck() {
    const raw = input.value.trim();
    errorEl.hidden = true;
    if (!raw) {
      errorEl.textContent = "Paste some email headers first, or pick a sample below.";
      errorEl.hidden = false;
      resultEl.hidden = true;
      return;
    }
    const data = analyze(raw);
    if (data.error) {
      errorEl.textContent = data.error;
      errorEl.hidden = false;
      resultEl.hidden = true;
      return;
    }
    render(data);
  }

  checkBtn.addEventListener("click", runCheck);
  clearBtn.addEventListener("click", function () {
    input.value = "";
    resultEl.hidden = true;
    errorEl.hidden = true;
    lastResult = null;
    downloadBtn.disabled = true;
    input.focus();
  });

  input.addEventListener("keydown", function (ev) {
    if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
      ev.preventDefault();
      runCheck();
    }
  });

  fileInput.addEventListener("change", function () {
    const file = fileInput.files && fileInput.files[0];
    if (!file) return;
    file.text().then(function (text) {
      input.value = text;
      fileInput.value = "";
      runCheck();
    }).catch(function () {
      fileInput.value = "";
      errorEl.textContent = "Could not read that file. Save the email as a .eml or .txt file and try again.";
      errorEl.hidden = false;
      resultEl.hidden = true;
    });
  });

  downloadBtn.addEventListener("click", function () {
    if (!lastResult) return;
    const blob = new Blob([buildReport(lastResult)], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "email-spoof-report.txt";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  });

  document.querySelectorAll("[data-sample]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      input.value = SAMPLES[btn.getAttribute("data-sample")];
      runCheck();
    });
  });

  // Load the genuine sample on first open so the tool is ready to try.
  input.value = SAMPLES.genuine;
})();
