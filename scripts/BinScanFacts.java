// Extract structural facts only; never execute the imported program.
import ghidra.app.script.GhidraScript;
public class BinScanFacts extends GhidraScript {
    public void run() throws Exception {
        var symbols = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        StringBuilder entries = new StringBuilder();
        for (int i=0; i<128 && symbols.hasNext(); i++) {
            if(i>0) entries.append(',');
            entries.append(Long.toUnsignedString(symbols.next().getOffset(),16));
        }
        println("BINSCAN_FACTS=" + currentProgram.getImageBase().toString() + ":" + currentProgram.getLanguage().getDefaultSpace().getSize() + ":" + entries);
    }
}
