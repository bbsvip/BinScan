import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.*;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.iface.value.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.*;

// Data only: read DEX structures, never put the APK on the Java classpath.
class BinScanStrings {
    static final Base64.Encoder b64 = Base64.getEncoder();
    static final BufferedWriter out = new BufferedWriter(new OutputStreamWriter(System.out, StandardCharsets.US_ASCII));
    static String owner;
    static int rows, classes;
    static long size;
    static String encode(String value) { return b64.encodeToString(value.getBytes(StandardCharsets.UTF_8)); }
    static void emit(String kind, String s) throws IOException {
        String row = owner + "\t" + kind + "\t" + encode(s);
        if (++rows > 4000000 || row.length() > 1048576 || (size += row.length()) > 536870912) throw new IOException("Index budget exceeded");
        out.write(row); out.newLine();
    }
    static void value(EncodedValue v, String kind, int depth) throws IOException {
        if (depth > 32) throw new IOException("Value depth limit");
        if (v instanceof StringEncodedValue s) emit(kind, s.getValue());
        else if (v instanceof ArrayEncodedValue a) for (var e : a.getValue()) value(e, kind, depth+1);
        else if (v instanceof AnnotationEncodedValue a) for (var e : a.getElements()) value(e.getValue(), "annotation", depth+1);
    }
    static void annotations(Iterable<? extends Annotation> list) throws IOException {
        for (var a : list) {
            if (a.getType().equals("Lkotlin/Metadata;")) continue;
            for (var e : a.getElements()) value(e.getValue(), "annotation", 0);
        }
    }
    static void scan(InputStream stream) throws IOException {
        var dex = DexBackedDexFile.fromInputStream(null, new BufferedInputStream(stream));
        for (var c : dex.getClasses()) {
            classes++;
            owner = encode(c.getType().substring(1,c.getType().length()-1).replace('/','.'));
            annotations(c.getAnnotations());
            for (var f : c.getFields()) {
                annotations(f.getAnnotations()); value(f.getInitialValue(), "constant", 0);
            }
            for (var m : c.getMethods()) {
                annotations(m.getAnnotations());
                for (var p : m.getParameters()) annotations(p.getAnnotations());
                var body=m.getImplementation();
                if (body!=null) for (var ins : body.getInstructions())
                    if (ins instanceof ReferenceInstruction i && i.getReference() instanceof StringReference s) emit("literal",s.getString());
            }
        }
    }
    public static void main(String[] args) throws Exception {
        int count=0; long total=0;
        try (var zip = new ZipFile(args[0])) {
            var entries=zip.entries();
            while (entries.hasMoreElements()) {
                var e=entries.nextElement();
                if (!e.getName().matches("classes[0-9]*\\.dex")) continue;
                if (++count>128 || e.getSize()<0 || e.getSize()>268435456 || (total+=e.getSize())>1073741824) throw new IOException("DEX budget exceeded");
                try (var in=zip.getInputStream(e)) { scan(in); }
            }
        }
        out.write("END\t"+count+"\t"+classes+"\t"+rows); out.newLine(); out.flush();
        if (System.out.checkError()) throw new IOException("Incomplete index");
    }
}
