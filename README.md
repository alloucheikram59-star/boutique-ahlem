# Boutique Ahlem

Online boutique for women's coats and blouses. A static site (`index.html` + `img/`) with one
Cloudflare Pages Function (`functions/api.js`) that handles the admin sign-in.

```
index.html          the whole storefront (6 pages, cart, order form, WhatsApp)
img/                product photos
functions/api.js    admin sign-in API, served at /api
_headers            security headers and image caching
```

## Deploy

1. **GitHub.** Create a repository and upload everything in this folder (keep the `img` and `functions` folders as they are).
2. **Cloudflare Pages.** Workers & Pages > Create > Pages > Connect to Git, choose the repository.
   - Framework preset: **None**
   - Build command: *(leave empty)*
   - Build output directory: **/** (or leave empty)
3. **KV namespace.** Workers & Pages > KV > Create a namespace (any name, for example `ahlem-admin`).
4. **Bind it.** Your Pages project > Settings > Bindings (Functions) > Add > KV namespace.
   - Variable name: **`ADMIN_KV`**
   - Namespace: the one you just created
5. **Secrets.** Your Pages project > Settings > Variables and Secrets > Add, type **Secret**:
   - **`ADMIN_SETUP_KEY`**: a long private key only you know (used once to create the account, and to reset a forgotten password)
   - **`SESSION_SECRET`**: 32 or more random characters (signs the sign-in cookie)
6. **Redeploy** (Deployments > the latest one > Retry deployment) so the binding and secrets take effect.

## First sign-in

Open `https://YOUR-SITE.pages.dev/#admin`, enter the setup key, choose your email or phone number and a
password (8+ characters, at least one letter and one number). After that, sign in with the email or
phone and the password. "Change password" is inside the admin page. "Forgot password?" asks for the setup key.

## Edit the store

- **WhatsApp number**: top of the `<script>` in `index.html`, line `const CFG = { whatsapp: "213000000000", whatsappShow: "+213 000 000 000", ... }`. `whatsapp` is digits only with the country code; `whatsappShow` is what visitors see.
- **Prices, names, descriptions, colours**: the `PRODUCTS` list just below it. Prices are in DA.
- **Photos**: put the file in `img/` and point the product's `col("color","file.jpg")` at it. To add a colour to a product, add another `col(...)` entry with its photo.

## What the admin area does today

It protects an owner-only area with a real password check on the server (salted PBKDF2 hash in KV,
signed HttpOnly session cookie, sign-in attempt limit). The area currently offers sign-in, sign-out and
change password. Orders are still sent to you through WhatsApp.
Update Boutique Ahlem deployment
