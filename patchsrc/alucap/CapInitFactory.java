package dev.alu.cap;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;

/**
 * Alpha-04 capture build: drop-in replacement for
 * {@code androidx.core.app.CoreComponentFactory} installed through the
 * manifest's {@code android:appComponentFactory} attribute.
 *
 * <p>On the very first component instantiation (Application) it loads
 * {@code libalucap.so} via {@link CapInit#init()}; every other behavior is
 * identical to the androidx factory it replaces (including its optional
 * CompatWrapped unwrapping, replicated by reflection so no compile-time
 * dependency on androidx.core is needed). Purely additive observation: no
 * game logic, network behavior or state is modified.</p>
 */
public class CapInitFactory extends AppComponentFactory {

    @Override
    public Application instantiateApplication(ClassLoader cl, String className)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        CapInit.init();
        Application app = (Application) super.instantiateApplication(cl, className);
        CapInit.setApplication(app);
        return (Application) wrap(app);
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String className, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return (Activity) wrap(super.instantiateActivity(cl, className, intent));
    }

    @Override
    public Service instantiateService(ClassLoader cl, String className, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return (Service) wrap(super.instantiateService(cl, className, intent));
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return (BroadcastReceiver) wrap(super.instantiateReceiver(cl, className, intent));
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String className)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return (ContentProvider) wrap(super.instantiateProvider(cl, className));
    }

    /** Mirrors androidx.core.app.CoreComponentFactory.checkCompatWrapper(). */
    private static Object wrap(Object obj) {
        if (obj == null) {
            return null;
        }
        try {
            Class<?> iface = Class.forName("androidx.core.app.CoreComponentFactory$CompatWrapped");
            if (iface.isInstance(obj)) {
                Object wrapper = iface.getMethod("getWrapper").invoke(obj);
                if (wrapper != null) {
                    return wrapper;
                }
            }
        } catch (Throwable ignored) {
            // androidx.core absent or wrapper failed: behave like the original factory
        }
        return obj;
    }
}
