# ============================================================
#  خادم منصة «مسار البكالوريا» — صورة Docker للنشر على Render / Koyeb
# ------------------------------------------------------------
#  • بلا أي حزمة npm (Node قياسي فقط) ⇒ بناء سريع وخفيف
#  • قاعدة البيانات: Turso (سحابية) — البيانات لا تضيع إعادة النشر
#  • مفتاح هوية الخادم يُمرَّر كمتغيّر بيئة MASAR_SRV_PRIV_JWK
#    (سرّ — يُوضع في Environment Variables في Render، لا في المستودع)
# ============================================================
FROM node:22-alpine

WORKDIR /app

COPY server.js turso.js ./

ENV NODE_ENV=production
ENV PORT=8787
ENV HOST=0.0.0.0
ENV MASAR_DATA=/app/data
ENV MASAR_KEYS=/app/keys

EXPOSE 8787

HEALTHCHECK --interval=60s --timeout=10s --start-period=25s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8787)+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
