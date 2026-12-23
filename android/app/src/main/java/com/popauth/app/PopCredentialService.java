package com.popauth.app;

import android.app.PendingIntent;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;

import androidx.annotation.NonNull;
import androidx.annotation.RequiresApi;
import androidx.credentials.exceptions.ClearCredentialException;
import androidx.credentials.exceptions.CreateCredentialException;
import androidx.credentials.exceptions.CreateCredentialUnknownException;
import androidx.credentials.exceptions.GetCredentialException;
import androidx.credentials.exceptions.GetCredentialUnknownException;
import androidx.credentials.provider.BeginCreateCredentialRequest;
import androidx.credentials.provider.BeginCreateCredentialResponse;
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest;
import androidx.credentials.provider.BeginGetCredentialOption;
import androidx.credentials.provider.BeginGetCredentialRequest;
import androidx.credentials.provider.BeginGetCredentialResponse;
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption;
import androidx.credentials.provider.CreateEntry;
import androidx.credentials.provider.CredentialProviderService;
import androidx.credentials.provider.ProviderClearCredentialStateRequest;
import androidx.credentials.provider.PublicKeyCredentialEntry;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Makes PopAuth appear in Android's passkey picker (Android 14 and newer).
 * This service only lists what is available. The actual work, including the fingerprint check,
 * happens in PasskeyActivity once the user picks an entry.
 */
@RequiresApi(34)
public class PopCredentialService extends CredentialProviderService {
    private static final AtomicInteger REQUEST_CODES = new AtomicInteger(1000);

    private PendingIntent pending(Intent intent) {
        // A different request code per entry is required, otherwise Android reuses one PendingIntent for all of them
        return PendingIntent.getActivity(this, REQUEST_CODES.incrementAndGet(), intent,
                PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private Intent activityIntent(String action) {
        return new Intent(this, PasskeyActivity.class).setAction(action).setPackage(getPackageName());
    }

    @Override
    public void onBeginCreateCredentialRequest(@NonNull BeginCreateCredentialRequest request,
                                               @NonNull CancellationSignal cancellationSignal,
                                               @NonNull OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException> callback) {
        try {
            if (!(request instanceof BeginCreatePublicKeyCredentialRequest)) {
                callback.onError(new CreateCredentialUnknownException("PopAuth only saves passkeys"));
                return;
            }
            CreateEntry entry = new CreateEntry.Builder("PopAuth", pending(activityIntent(PasskeyActivity.ACTION_CREATE)))
                    .setDescription("Save a passkey on this device")
                    .setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
                    .build();
            callback.onResult(new BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build());
        } catch (Exception e) {
            callback.onError(new CreateCredentialUnknownException(String.valueOf(e.getMessage())));
        }
    }

    @Override
    public void onBeginGetCredentialRequest(@NonNull BeginGetCredentialRequest request,
                                            @NonNull CancellationSignal cancellationSignal,
                                            @NonNull OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> callback) {
        try {
            PasskeyStore store = new PasskeyStore(this);
            BeginGetCredentialResponse.Builder response = new BeginGetCredentialResponse.Builder();
            for (BeginGetCredentialOption option : request.getBeginGetCredentialOptions()) {
                if (!(option instanceof BeginGetPublicKeyCredentialOption)) continue;
                BeginGetPublicKeyCredentialOption pk = (BeginGetPublicKeyCredentialOption) option;
                JSONObject json = new JSONObject(pk.getRequestJson());
                String rpId = json.optString("rpId");
                if (rpId.isEmpty()) continue;

                // allowCredentials limits which passkeys the site accepts; empty means any
                Set<String> allowed = new HashSet<>();
                JSONArray allow = json.optJSONArray("allowCredentials");
                if (allow != null) {
                    for (int i = 0; i < allow.length(); i++) allowed.add(allow.getJSONObject(i).optString("id"));
                }

                for (PasskeyStore.Meta m : store.forRp(rpId)) {
                    if (!allowed.isEmpty() && !allowed.contains(m.id)) continue;
                    Intent intent = activityIntent(PasskeyActivity.ACTION_GET).putExtra(PasskeyActivity.EXTRA_CREDENTIAL_ID, m.id);
                    String name = !m.userName.isEmpty() ? m.userName : (!m.displayName.isEmpty() ? m.displayName : m.rpId);
                    PublicKeyCredentialEntry.Builder entry = new PublicKeyCredentialEntry.Builder(this, name, pending(intent), pk)
                            .setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher));
                    if (!m.rpName.isEmpty()) entry.setDisplayName(m.rpName);
                    response.addCredentialEntry(entry.build());
                }
            }
            callback.onResult(response.build());
        } catch (Exception e) {
            callback.onError(new GetCredentialUnknownException(String.valueOf(e.getMessage())));
        }
    }

    @Override
    public void onClearCredentialStateRequest(@NonNull ProviderClearCredentialStateRequest request,
                                              @NonNull CancellationSignal cancellationSignal,
                                              @NonNull OutcomeReceiver<Void, ClearCredentialException> callback) {
        callback.onResult(null);
    }
}
