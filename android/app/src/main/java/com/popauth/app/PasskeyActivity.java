package com.popauth.app;

import android.content.Intent;
import android.content.res.AssetManager;
import android.os.Build;
import android.os.Bundle;
import android.util.Base64;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.credentials.CreatePublicKeyCredentialRequest;
import androidx.credentials.CreatePublicKeyCredentialResponse;
import androidx.credentials.CreateCredentialRequest;
import androidx.credentials.GetCredentialResponse;
import androidx.credentials.GetPublicKeyCredentialOption;
import androidx.credentials.CredentialOption;
import androidx.credentials.PublicKeyCredential;
import androidx.credentials.exceptions.CreateCredentialCancellationException;
import androidx.credentials.exceptions.CreateCredentialUnknownException;
import androidx.credentials.exceptions.GetCredentialCancellationException;
import androidx.credentials.exceptions.GetCredentialUnknownException;
import androidx.credentials.provider.CallingAppInfo;
import androidx.credentials.provider.PendingIntentHandler;
import androidx.credentials.provider.ProviderCreateCredentialRequest;
import androidx.credentials.provider.ProviderGetCredentialRequest;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;

/**
 * The approval screen for saving a passkey or signing in with one.
 * It checks the calling browser against an allowlist, asks for fingerprint or screen lock,
 * then lets the Rust engine create or sign. Nothing here touches the network.
 */
public class PasskeyActivity extends AppCompatActivity {
    static final String ACTION_CREATE = "com.popauth.app.CREATE_PASSKEY";
    static final String ACTION_GET = "com.popauth.app.GET_PASSKEY";
    static final String EXTRA_CREDENTIAL_ID = "com.popauth.app.CREDENTIAL_ID";

    private static final int AUTHENTICATORS =
            BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL;

    private boolean creating;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        creating = ACTION_CREATE.equals(getIntent().getAction());
        if (Build.VERSION.SDK_INT < 34 || (!creating && !ACTION_GET.equals(getIntent().getAction()))) {
            finish();
            return;
        }
        try {
            if (creating) startCreate(getIntent());
            else startGet(getIntent());
        } catch (Exception e) {
            fail(e.getMessage(), false);
        }
    }

    // ---------------------------------------------------------------- create

    private void startCreate(Intent intent) throws Exception {
        ProviderCreateCredentialRequest req = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent);
        if (req == null) throw new Exception("No request from Android");
        CreateCredentialRequest calling = req.getCallingRequest();
        if (!(calling instanceof CreatePublicKeyCredentialRequest)) throw new Exception("Not a passkey request");
        CreatePublicKeyCredentialRequest pk = (CreatePublicKeyCredentialRequest) calling;

        String origin = verifiedOrigin(req.getCallingAppInfo());
        byte[] clientDataHash = pk.getClientDataHash();
        if (clientDataHash == null) throw new Exception("PopAuth only saves passkeys for websites opened in a browser");

        JSONObject opts = new JSONObject(pk.getRequestJson());
        JSONObject rp = opts.optJSONObject("rp");
        JSONObject user = opts.optJSONObject("user");
        if (user == null) throw new Exception("The site did not say which account this is for");
        String rpId = rp != null ? rp.optString("id", "") : "";
        if (rpId.isEmpty()) rpId = new URI(origin).getHost();
        if (rpId == null || !PasskeyCore.rpMatchesOrigin(origin, rpId)) throw new Exception("This site is not allowed to use that passkey domain");

        PasskeyStore store = new PasskeyStore(this);
        JSONArray exclude = opts.optJSONArray("excludeCredentials");
        if (exclude != null) {
            for (int i = 0; i < exclude.length(); i++) {
                PasskeyStore.Meta m = store.find(exclude.getJSONObject(i).optString("id"));
                if (m != null && m.rpId.equals(rpId)) throw new Exception("You already have a passkey for this account on this device");
            }
        }

        JSONArray algs = opts.optJSONArray("pubKeyCredParams");
        JSONArray algList = new JSONArray();
        if (algs != null) for (int i = 0; i < algs.length(); i++) algList.put(algs.getJSONObject(i).optInt("alg"));

        final JSONObject engineRequest = new JSONObject()
                .put("rpId", rpId)
                .put("rpName", rp != null ? rp.optString("name", "") : "")
                .put("clientDataHash", b64(clientDataHash))
                .put("userId", user.optString("id"))
                .put("userName", user.optString("name", ""))
                .put("userDisplayName", user.optString("displayName", ""))
                .put("pubKeyCredParams", algList);

        String site = rp != null && !rp.optString("name", "").isEmpty() ? rp.optString("name") : rpId;
        authenticate("Create a passkey", site + " for " + user.optString("name", "your account"), () -> {
            try {
                JSONObject out = new JSONObject(PasskeyCore.create(engineRequest.toString()));
                if (out.has("error")) throw new Exception(out.getString("error"));
                store.add(out.getJSONObject("record"));

                String id = out.getString("credentialId");
                JSONObject response = new JSONObject()
                        // The browser builds clientDataJSON itself, because it supplied the hash
                        .put("clientDataJSON", "")
                        .put("attestationObject", out.getString("attestationObject"))
                        .put("transports", new JSONArray().put("internal"))
                        .put("authenticatorData", out.getString("authenticatorData"))
                        .put("publicKeyAlgorithm", out.getInt("publicKeyAlgorithm"))
                        .put("publicKey", out.getString("publicKey"));
                JSONObject credential = new JSONObject()
                        .put("id", id).put("rawId", id).put("type", "public-key")
                        .put("authenticatorAttachment", "platform")
                        .put("response", response)
                        .put("clientExtensionResults", new JSONObject());

                Intent result = new Intent();
                PendingIntentHandler.setCreateCredentialResponse(result, new CreatePublicKeyCredentialResponse(credential.toString()));
                setResult(RESULT_OK, result);
                finish();
            } catch (Exception e) {
                fail(e.getMessage(), false);
            }
        });
    }

    // ---------------------------------------------------------------- get

    private void startGet(Intent intent) throws Exception {
        ProviderGetCredentialRequest req = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent);
        if (req == null) throw new Exception("No request from Android");
        GetPublicKeyCredentialOption pk = null;
        for (CredentialOption o : req.getCredentialOptions()) {
            if (o instanceof GetPublicKeyCredentialOption) {
                pk = (GetPublicKeyCredentialOption) o;
                break;
            }
        }
        if (pk == null) throw new Exception("Not a passkey request");

        String origin = verifiedOrigin(req.getCallingAppInfo());
        byte[] clientDataHash = pk.getClientDataHash();
        if (clientDataHash == null) throw new Exception("PopAuth only signs in to websites opened in a browser");

        JSONObject opts = new JSONObject(pk.getRequestJson());
        String rpId = opts.optString("rpId", "");
        if (rpId.isEmpty()) rpId = new URI(origin).getHost();
        if (rpId == null || !PasskeyCore.rpMatchesOrigin(origin, rpId)) throw new Exception("This site is not allowed to use that passkey domain");

        String credentialId = intent.getStringExtra(EXTRA_CREDENTIAL_ID);
        PasskeyStore store = new PasskeyStore(this);
        PasskeyStore.Meta meta = PasskeyStore.isSafeId(credentialId) ? store.find(credentialId) : null;
        if (meta == null || !meta.rpId.equals(rpId)) throw new Exception("That passkey was not found");

        final String finalRpId = rpId;
        final String finalId = credentialId;
        final String hash = b64(clientDataHash);
        authenticate("Sign in with a passkey", (meta.rpName.isEmpty() ? rpId : meta.rpName) + (meta.userName.isEmpty() ? "" : " as " + meta.userName), () -> {
            try {
                JSONObject record = store.load(finalId);
                JSONObject engineRequest = new JSONObject().put("rpId", finalRpId).put("clientDataHash", hash).put("record", record);
                JSONObject out = new JSONObject(PasskeyCore.assertion(engineRequest.toString()));
                if (out.has("error")) throw new Exception(out.getString("error"));

                JSONObject response = new JSONObject()
                        .put("clientDataJSON", "")
                        .put("authenticatorData", out.getString("authenticatorData"))
                        .put("signature", out.getString("signature"))
                        .put("userHandle", out.getString("userHandle"));
                JSONObject credential = new JSONObject()
                        .put("id", finalId).put("rawId", finalId).put("type", "public-key")
                        .put("authenticatorAttachment", "platform")
                        .put("response", response)
                        .put("clientExtensionResults", new JSONObject());

                Intent result = new Intent();
                PendingIntentHandler.setGetCredentialResponse(result, new GetCredentialResponse(new PublicKeyCredential(credential.toString())));
                setResult(RESULT_OK, result);
                finish();
            } catch (Exception e) {
                fail(e.getMessage(), false);
            }
        });
    }

    // ---------------------------------------------------------------- shared

    /** Only browsers on the allowlist may ask for passkeys: they are the ones that check the website's address for us. */
    private String verifiedOrigin(CallingAppInfo app) throws Exception {
        if (app == null) throw new Exception("Unknown app");
        String origin = app.getOrigin(readAsset("privileged_browsers.json"));
        if (origin == null || origin.isEmpty()) {
            throw new Exception("PopAuth only works with passkeys for websites in a supported browser");
        }
        return origin;
    }

    private String readAsset(String name) throws Exception {
        AssetManager assets = getAssets();
        try (InputStream in = assets.open(name)) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static String b64(byte[] bytes) {
        return Base64.encodeToString(bytes, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    }

    private void authenticate(String title, String subtitle, Runnable onSuccess) {
        if (!PasskeyCore.isLoaded()) {
            fail("The passkey engine is missing from this build", false);
            return;
        }
        if (BiometricManager.from(this).canAuthenticate(AUTHENTICATORS) != BiometricManager.BIOMETRIC_SUCCESS) {
            fail("Set up a fingerprint or screen lock on this phone to use passkeys", false);
            return;
        }
        BiometricPrompt prompt = new BiometricPrompt(this, ContextCompat.getMainExecutor(this), new BiometricPrompt.AuthenticationCallback() {
            @Override
            public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                onSuccess.run();
            }

            @Override
            public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                boolean cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED
                        || errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON
                        || errorCode == BiometricPrompt.ERROR_CANCELED;
                fail(String.valueOf(errString), cancelled);
            }
        });
        prompt.authenticate(new BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(AUTHENTICATORS)
                .build());
    }

    private void fail(String message, boolean cancelled) {
        Intent result = new Intent();
        if (creating) {
            PendingIntentHandler.setCreateCredentialException(result, cancelled
                    ? new CreateCredentialCancellationException()
                    : new CreateCredentialUnknownException(message));
        } else {
            PendingIntentHandler.setGetCredentialException(result, cancelled
                    ? new GetCredentialCancellationException()
                    : new GetCredentialUnknownException(message));
        }
        if (!cancelled && message != null) Toast.makeText(this, message, Toast.LENGTH_LONG).show();
        setResult(RESULT_OK, result);
        finish();
    }
}
