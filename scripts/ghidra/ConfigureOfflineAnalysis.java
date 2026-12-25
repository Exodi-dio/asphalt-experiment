import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

/** Keeps targeted string/reference analysis within the headless runner's memory budget. */
public class ConfigureOfflineAnalysis extends GhidraScript {
    private static final String[] DISABLED_ANALYZERS = {
        "Variadic Function Signature Override",
        "Decompiler Switch Analysis",
        "Decompiler Parameter ID"
    };

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            return;
        }
        AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
        Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        for (String name : DISABLED_ANALYZERS) {
            if (!options.contains(name)) {
                println("OfflineAnalysis: analyzer option not registered: " + name);
                continue;
            }
            setAnalysisOption(currentProgram, name, "false");
            boolean enabled = options.getBoolean(name, true);
            println("OfflineAnalysis: analyzer '" + name + "' enabled=" + enabled);
        }
        manager.initializeOptions();
    }
}
