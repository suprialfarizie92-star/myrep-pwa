import { serve } from "https://deno.land/std@0.177.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "https://esm.sh/@simplewebauthn/server@10.0.1";

const RP_ID = "myrep-pwa.vercel.app";
const ORIGIN = "https://myrep-pwa.vercel.app";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });

  const supabase = createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
  );

  const body = await req.json();

  if (body.action === "options") {
    const email = body.nrp.includes("@") ? body.nrp.toLowerCase() : `${body.nrp.toLowerCase()}@login.rep.local`;
    const { data: userList } = await supabase.auth.admin.listUsers();
    const user = userList.users.find((u) => u.email?.toLowerCase() === email);
    if (!user) {
      return new Response(JSON.stringify({ error: "Akun tidak ditemukan" }), { status: 404, headers: corsHeaders });
    }

    const { data: keys } = await supabase
      .from("user_passkeys")
      .select("credential_id")
      .eq("user_id", user.id);

    if (!keys || keys.length === 0) {
      return new Response(JSON.stringify({ error: "Biometrik belum didaftarkan pada akun ini" }), { status: 404, headers: corsHeaders });
    }

    const options = await generateAuthenticationOptions({
      rpID: RP_ID,
      userVerification: "required",
      allowCredentials: keys.map((k) => ({ id: k.credential_id, type: "public-key" })),
    });

    await supabase.from("webauthn_challenges").insert({
      user_id: user.id,
      challenge: options.challenge,
      type: "login",
    });

    return new Response(JSON.stringify(options), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  if (body.action === "verify") {
    const { data: passkey } = await supabase
      .from("user_passkeys")
      .select("*")
      .eq("credential_id", body.credential.id)
      .maybeSingle();

    if (!passkey) {
      return new Response(JSON.stringify({ error: "Passkey tidak terdaftar" }), { status: 404, headers: corsHeaders });
    }

    const { data: ch } = await supabase
      .from("webauthn_challenges")
      .select("*")
      .eq("user_id", passkey.user_id)
      .eq("type", "login")
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    if (!ch) {
      return new Response(JSON.stringify({ error: "Challenge kadaluarsa" }), { status: 400, headers: corsHeaders });
    }

    const publicKeyBytes = Uint8Array.from(atob(passkey.public_key), (c) => c.charCodeAt(0));

    const verification = await verifyAuthenticationResponse({
      response: body.credential,
      expectedChallenge: ch.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      authenticator: {
        credentialID: passkey.credential_id,
        credentialPublicKey: publicKeyBytes,
        counter: passkey.counter,
      },
    });

    if (!verification.verified) {
      return new Response(JSON.stringify({ error: "Verifikasi biometrik gagal" }), { status: 401, headers: corsHeaders });
    }

    await supabase.from("user_passkeys").update({ counter: verification.authenticationInfo.newCounter }).eq("id", passkey.id);
    await supabase.from("webauthn_challenges").delete().eq("id", ch.id);

    const { data: userData } = await supabase.auth.admin.getUserById(passkey.user_id);
    const { data: linkData, error: linkErr } = await supabase.auth.admin.generateLink({
      type: "magiclink",
      email: userData.user!.email!,
    });

    if (linkErr) {
      return new Response(JSON.stringify({ error: linkErr.message }), { status: 500, headers: corsHeaders });
    }

    return new Response(JSON.stringify({ verified: true, token_hash: linkData.properties.hashed_token, email: userData.user!.email }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  return new Response(JSON.stringify({ error: "Invalid action" }), { status: 400, headers: corsHeaders });
});
