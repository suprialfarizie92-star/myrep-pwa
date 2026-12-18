import { serve } from "https://deno.land/std@0.177.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
} from "https://esm.sh/@simplewebauthn/server@10.0.1";

const RP_NAME = "My REP - PT. Ryan Eka Pratama";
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

  const authHeader = req.headers.get("Authorization");
  if (!authHeader) {
    return new Response(JSON.stringify({ error: "Unauthorized" }), { status: 401, headers: corsHeaders });
  }
  const { data: { user }, error: userErr } = await supabase.auth.getUser(authHeader.replace("Bearer ", ""));
  if (userErr || !user) {
    return new Response(JSON.stringify({ error: "Invalid user" }), { status: 401, headers: corsHeaders });
  }

  const body = await req.json();

  if (body.action === "options") {
    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID,
      userName: user.email || user.id,
      attestationType: "none",
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
        authenticatorAttachment: "platform",
      },
    });

    await supabase.from("webauthn_challenges").insert({
      user_id: user.id,
      challenge: options.challenge,
      type: "register",
    });

    return new Response(JSON.stringify(options), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  if (body.action === "verify") {
    const { data: ch } = await supabase
      .from("webauthn_challenges")
      .select("*")
      .eq("user_id", user.id)
      .eq("type", "register")
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    if (!ch) {
      return new Response(JSON.stringify({ error: "Challenge tidak ditemukan" }), { status: 400, headers: corsHeaders });
    }

    const verification = await verifyRegistrationResponse({
      response: body.credential,
      expectedChallenge: ch.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });

    if (!verification.verified || !verification.registrationInfo) {
      return new Response(JSON.stringify({ error: "Verifikasi gagal" }), { status: 400, headers: corsHeaders });
    }

    const { credentialID, credentialPublicKey, counter } = verification.registrationInfo;

    await supabase.from("user_passkeys").insert({
      user_id: user.id,
      credential_id: credentialID,
      public_key: btoa(String.fromCharCode(...credentialPublicKey)),
      counter,
      device_name: body.device_name || "Perangkat Mobile",
    });

    await supabase.from("webauthn_challenges").delete().eq("id", ch.id);

    return new Response(JSON.stringify({ verified: true }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  return new Response(JSON.stringify({ error: "Invalid action" }), { status: 400, headers: corsHeaders });
});
