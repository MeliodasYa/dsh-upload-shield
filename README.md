# dsh-upload-shield

Zero-token file upload security auditor for JS/TS and Python: flags spoofable client MIME checks without magic-byte verification, unbounded multipart sizes, raw originalname paths, uploads written inside public webroots, and public-read ACLs, plus a polyglot-safe magic-byte validator generator.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `upload_shield_scan`: Scan JS/TS and Python upload handlers for client MIME trust, unbounded multipart size, raw originalname paths, public webroot storage, and public-read ACLs.
- `upload_shield_generate_validator`: Generate polyglot-safe Node.js & Python magic-byte validators and UUID storage name helpers from 'types=png,jpeg,pdf,webp maxMb=5'.

## Develop

```bash
npm run check
```

## License

MIT
