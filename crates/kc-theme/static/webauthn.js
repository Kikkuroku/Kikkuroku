(() => {
  const form = document.getElementById("webauthn");
  if (!form) return;
  const encode = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const decode = (text) => Uint8Array.from(
    atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const credentials = (list) => (list || []).map((d) => ({ ...d, id: decode(d.id) }));
  const creation = (o) => ({ ...o, challenge: decode(o.challenge),
    user: { ...o.user, id: decode(o.user.id) },
    excludeCredentials: credentials(o.excludeCredentials) });
  const request = (o) => ({ ...o, challenge: decode(o.challenge),
    allowCredentials: credentials(o.allowCredentials) });
  const send = (values) => {
    Object.entries(values).forEach(([name, value]) => { form.elements[name].value = value; });
    form.submit();
  };
  const created = (c) => send({
    clientDataJSON: encode(c.response.clientDataJSON),
    attestationObject: encode(c.response.attestationObject),
    transports: (c.response.getTransports ? c.response.getTransports() : []).join(","),
  });
  const asserted = (c) => send({
    credentialId: encode(c.rawId),
    clientDataJSON: encode(c.response.clientDataJSON),
    authenticatorData: encode(c.response.authenticatorData),
    signature: encode(c.response.signature),
    userHandle: c.response.userHandle ? encode(c.response.userHandle) : "",
  });
  const failed = (e) => send({ error: (e && e.name) || "Error" });
  const options = JSON.parse(form.dataset.options);
  const supported = Boolean(window.PublicKeyCredential);
  if (form.dataset.mode === "conditional") {
    if (supported && PublicKeyCredential.isConditionalMediationAvailable) {
      PublicKeyCredential.isConditionalMediationAvailable()
        .then((available) => available && navigator.credentials
          .get({ mediation: "conditional", publicKey: request(options) })
          .then(asserted))
        .catch(() => {});
    }
    return;
  }
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!supported) {
      failed({ name: "NotSupportedError" });
    } else if (form.dataset.mode === "create") {
      navigator.credentials.create({ publicKey: creation(options) }).then(created, failed);
    } else {
      navigator.credentials.get({ publicKey: request(options) }).then(asserted, failed);
    }
  });
})();
