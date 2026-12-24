package com.popauth.app;

import android.content.Intent;
import android.net.Uri;
import android.os.Build;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

/** Lets the app screens list and delete passkeys and open Android's passkey settings. */
@CapacitorPlugin(name = "Passkeys")
public class PasskeysPlugin extends Plugin {

    @PluginMethod
    public void status(PluginCall call) {
        JSObject r = new JSObject();
        r.put("sdk", Build.VERSION.SDK_INT);
        r.put("engine", PasskeyCore.isLoaded());
        call.resolve(r);
    }

    @PluginMethod
    public void list(PluginCall call) {
        JSArray items = new JSArray();
        for (PasskeyStore.Meta m : new PasskeyStore(getContext()).list()) items.put(m.toJson());
        JSObject r = new JSObject();
        r.put("items", items);
        call.resolve(r);
    }

    @PluginMethod
    public void remove(PluginCall call) {
        String id = call.getString("id");
        if (!PasskeyStore.isSafeId(id)) {
            call.reject("Bad passkey id");
            return;
        }
        new PasskeyStore(getContext()).remove(id);
        call.resolve();
    }

    @PluginMethod
    public void exportAll(PluginCall call) {
        try {
            JSObject r = new JSObject();
            r.put("items", new JSArray(new PasskeyStore(getContext()).exportAll().toString()));
            call.resolve(r);
        } catch (Exception e) {
            call.reject("Could not read the passkeys");
        }
    }

    @PluginMethod
    public void importAll(PluginCall call) {
        try {
            JSArray recs = call.getArray("records");
            int added = recs == null ? 0 : new PasskeyStore(getContext()).importAll(recs);
            JSObject r = new JSObject();
            r.put("added", added);
            call.resolve(r);
        } catch (Exception e) {
            call.reject("Could not save the passkeys");
        }
    }

    /** Hands a scanned "FIDO:/" sign-in QR code to Android, which runs the phone-as-passkey flow for another device. */
    @PluginMethod
    public void openFido(PluginCall call) {
        String uri = call.getString("uri");
        if (uri == null || !uri.matches("^FIDO:/[0-9]{20,2000}$")) {
            call.reject("That is not a passkey sign-in QR code");
            return;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(uri));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            getContext().startActivity(intent);
            call.resolve();
        } catch (Exception e) {
            call.reject("This phone could not open the passkey sign-in");
        }
    }

    @PluginMethod
    public void openSettings(PluginCall call) {
        try {
            Intent intent = new Intent("android.settings.CREDENTIAL_PROVIDER");
            intent.setData(Uri.parse("package:" + getContext().getPackageName()));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            getContext().startActivity(intent);
            call.resolve();
        } catch (Exception e) {
            call.reject("Could not open Android settings");
        }
    }
}
