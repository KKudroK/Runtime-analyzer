// Go 1.27 Core의 저장된 코드 바이트에서 정규화 P-code의 정의/사용 관계를 꺼낸다.
//
// 입력은 --postScript 뒤의 세 인자다.
//   1. pclntab/ftab에서 얻은 함수 시작·상한 주소 TSV
//   2. JSON 출력 경로
//   3. 원본 Core 코드 바이트 묶음의 SHA-256 (호출자가 계산·검증)
//
// 이 스크립트는 실행을 재생하지 않는다. Ghidra가 정적으로 계산한 함수 내부
// 값 흐름만 내보낸다. 특히 CALL의 출력이나 인자가 Go internal ABI와 맞는지,
// LOAD/STORE가 실제 Core의 어느 힙 객체를 가리키는지는 여기서 확정하지 않는다.
// 함수 경계는 다음 ftab entry를 상한으로 삼으므로 패딩/인라인 함수에 주의한다.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;

import java.io.BufferedWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Iterator;
import java.util.List;

public class GoPcodeExport extends GhidraScript {
    // 잘못된 ftab/긴 함수가 decompiler와 디스크를 무제한 소모하지 않도록 막는다.
    private static final long MAX_FUNCTION_BYTES = 1L << 20;
    private static final int MAX_FUNCTIONS = 4096;
    private static final int MAX_OPS_PER_FUNCTION = 200000;
    private static final int DECOMPILE_TIMEOUT_SECONDS = 20;

    /** SequenceNumber의 instruction 주소와 sub-address는 op별 고유 ID다. */
    private static String opId(PcodeOp op) {
        if (op == null) {
            return null;
        }
        SequenceNumber seq = op.getSeqnum();
        return Long.toHexString(seq.getTarget().getOffset()) + ":" + seq.getTime();
    }

    /** 문자열을 작은 JSON writer에 안전하게 넣는다. 별도 JSON jar가 필요 없다. */
    private static String quote(String input) {
        if (input == null) {
            return "null";
        }
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.append('"').toString();
    }

    /**
     * varnode의 저장 공간, 오프셋, 크기, 정의한 op를 보존한다.
     * register/stack/unique/constant는 공간 이름으로만 구별하며 '변수명'이라고
     * 해석하지 않는다. def=null은 정의가 없거나 함수 입력이라는 뜻일 수 있다.
     */
    private String varnodeJson(Varnode node) {
        if (node == null) {
            return "null";
        }
        String space = node.getAddress().getAddressSpace().getName();
        String definition = opId(node.getDef());
        // Ghidra register-space offset를 Linux NT_PRSTATUS와 연결할 때
        // 하드코딩된 offset 표 대신 Ghidra 자체 레지스터 이름을 내보낸다.
        // unique/stack/constant varnode에서는 null이 정상이다.
        Register register = currentProgram.getRegister(node);
        String registerName = register == null ? null : register.getName();
        return "{\"space\":" + quote(space)
            + ",\"offset\":" + Long.toUnsignedString(node.getOffset())
            + ",\"size\":" + node.getSize()
            + ",\"register_name\":" + quote(registerName)
            + ",\"def\":" + quote(definition) + "}";
    }

    private void writeOp(Writer out, PcodeOp op) throws Exception {
        out.write("{\"id\":");
        out.write(quote(opId(op)));
        out.write(",\"pc\":");
        out.write(Long.toUnsignedString(op.getSeqnum().getTarget().getOffset()));
        out.write(",\"op\":");
        out.write(quote(op.getMnemonic()));
        out.write(",\"output\":");
        out.write(varnodeJson(op.getOutput()));
        out.write(",\"inputs\":[");
        for (int i = 0; i < op.getNumInputs(); i++) {
            if (i > 0) out.write(',');
            out.write(varnodeJson(op.getInput(i)));
        }
        out.write("]}");
    }

    /**
     * TSV에서 하나를 읽는다. 끝 주소는 ftab의 '다음 함수 시작'으로 실제 함수
     * 마지막 명령 주소는 아닐 수 있다. 범위 바깥·0바이트·1MiB 초과는 거절한다.
     */
    private String exportFunction(String line,
                                  DecompInterface decompiler) throws Exception {
        String[] cells = line.split("\t", 3);
        if (cells.length < 2) {
            throw new IllegalArgumentException("malformed function TSV row");
        }
        long entry = Long.parseUnsignedLong(cells[0], 16);
        long end = Long.parseUnsignedLong(cells[1], 16);
        String prefix = "{\"entry_va\":" + Long.toUnsignedString(entry);
        if (end <= entry || end - entry > MAX_FUNCTION_BYTES) {
            return prefix + ",\"status\":\"invalid_interval\",\"ops\":[]}";
        }
        Address first = toAddr(entry);
        Address last = toAddr(end - 1);
        if (!currentProgram.getMemory().contains(first) ||
            !currentProgram.getMemory().contains(last)) {
            return prefix + ",\"status\":\"code_not_imported\",\"ops\":[]}";
        }
        try {
            // -noanalysis 모드에서도 분석할 함수 시작점을 명시한다. 디스어셈블
            // 성공만으로 모든 분기와 간접 호출을 알아냈다고 간주하지 않는다.
            if (!disassemble(first)) {
                return prefix + ",\"status\":\"disassembly_failed\",\"ops\":[]}";
            }
            Function function = currentProgram.getFunctionManager().getFunctionAt(first);
            if (function == null) {
                AddressSet bodyUpperBound = new AddressSet(first, last);
                function = currentProgram.getFunctionManager().createFunction(
                    null, first, bodyUpperBound, SourceType.ANALYSIS);
            }
            if (function == null) {
                return prefix + ",\"status\":\"function_creation_failed\",\"ops\":[]}";
            }
            // 같은 DecompInterface를 여러 함수에 재사용한다. 방금 생성한
            // 함수/명령을 이전 decompiler 캐시와 혼동하지 않도록 비운다.
            decompiler.flushCache();
            DecompileResults result = decompiler.decompileFunction(
                function, DECOMPILE_TIMEOUT_SECONDS, monitor);
            if (result == null || !result.decompileCompleted() ||
                result.getHighFunction() == null) {
                return prefix + ",\"status\":\"decompile_failed\",\"reason\":"
                    + quote(result == null ? "null result or timeout" : result.getErrorMessage())
                    + ",\"ops\":[]}";
            }
            HighFunction high = result.getHighFunction();
            Iterator<PcodeOpAST> ops = high.getPcodeOps();
            // 함수 하나의 출력을 메모리에서 완성한 뒤 파일에 쓰므로, 중간
            // 오류가 생겨도 JSON이 반쯤 쓰인 채 성공처럼 보이지 않는다.
            StringWriter out = new StringWriter();
            out.write(prefix);
            out.write(",\"status\":\"ok\",\"ops\":[");
            int count = 0;
            while (ops.hasNext()) {
                PcodeOpAST op = ops.next();
                if (count >= MAX_OPS_PER_FUNCTION) {
                    // 여기서 결과를 억지로 완성 처리하면 일부 use/def가 사라진다.
                    // 따라서 이 상한을 넘어간 함수 전체는 예외로 출력 처리한다.
                    throw new IllegalStateException("pcode_operation_limit_exceeded");
                }
                long pc = op.getSeqnum().getTarget().getOffset();
                if (Long.compareUnsigned(pc, entry) < 0 ||
                    Long.compareUnsigned(pc, end) >= 0) {
                    throw new IllegalStateException("pcode_pc_outside_function_interval");
                }
                if (count++ > 0) out.write(',');
                writeOp(out, op);
            }
            out.write("]}");
            return out.toString();
        } catch (Exception error) {
            // 실패한 함수만 보류한다. 예외 메시지는 근거가 아니며 원본
            // 바이트가 틀렸다는 뜻도 아니다. 다음 함수는 계속 시도한다.
            return prefix + ",\"status\":\"function_error\",\"reason\":"
                + quote(error.getClass().getSimpleName() + ": " + error.getMessage())
                + ",\"ops\":[]}";
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3) {
            throw new IllegalArgumentException(
                "usage: GoPcodeExport.java <functions.tsv> <output.json> <module_sha256>");
        }
        Path functionFile = Paths.get(args[0]);
        Path outputFile = Paths.get(args[1]);
        String sha = args[2];
        if (!sha.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("invalid module SHA-256");
        }
        List<String> rows = Files.readAllLines(functionFile, StandardCharsets.UTF_8);
        if (rows.size() > MAX_FUNCTIONS) {
            throw new IllegalArgumentException("too many functions; use a bounded selection");
        }
        Files.createDirectories(outputFile.toAbsolutePath().getParent());

        DecompInterface decompiler = new DecompInterface();
        // normalize는 C 표현식의 보기 좋은 출력보다 SSA형 P-code 값 흐름을
        // 보존하는 데 적합하다. Go ABI/지역변수 의미는 이후 별도 검증한다.
        decompiler.setSimplificationStyle("normalize");
        decompiler.toggleCCode(false);
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("Ghidra decompiler could not open program");
        }
        try (BufferedWriter out = Files.newBufferedWriter(
                outputFile, StandardCharsets.UTF_8)) {
            out.write("{\"schema\":\"kkudrok-ghidra-pcode/1\",\"module_sha256\":");
            out.write(quote(sha));
            out.write(",\"module_base_va\":");
            out.write(Long.toUnsignedString(
                currentProgram.getMemory().getMinAddress().getOffset()));
            out.write(",\"functions\":[");
            int emitted = 0;
            for (String row : rows) {
                if (row.isBlank()) continue;
                if (emitted++ > 0) out.write(',');
                out.write(exportFunction(row, decompiler));
            }
            out.write("]}");
        } finally {
            decompiler.dispose();
        }
    }
}
