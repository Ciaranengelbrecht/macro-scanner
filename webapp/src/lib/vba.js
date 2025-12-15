import JSZip from "jszip";
import { CompoundFile } from "./cfb.js";
import { timestamp } from "./utils.js";

const ZIP_SIGNATURE = 0x504b0304;
const CFB_SIGNATURE_LOW = 0xe011cfd0;
const CFB_SIGNATURE_HIGH = 0xa1b11ae1;

const latinDecoder = (() => {
    const labels = ["windows-1252", "latin1", "utf-8"];
    for (const label of labels) {
        try {
            return new TextDecoder(label, { fatal: false });
        } catch (error) {
            continue;
        }
    }
    return new TextDecoder();
})();

export async function extractVbaFromBuffer(buffer, log) {
    const view = new DataView(buffer);

    if (view.byteLength >= 8) {
        const sig = Array.from(new Uint8Array(buffer, 0, Math.min(8, buffer.byteLength)))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join(" ");
        log.push(timestamp(`File signature: ${sig}`));
    }

    if (isZip(view)) {
        log.push(timestamp("Detected OpenXML container (ZIP)."));
        return extractFromZip(buffer, log);
    }
    if (isCompoundFile(view)) {
        log.push(timestamp("Detected compound binary container."));
        return extractFromCompound(buffer, log);
    }

    log.push(timestamp("Attempting ZIP extraction as fallback..."));
    try {
        return await extractFromZip(buffer, log);
    } catch (zipError) {
        log.push(timestamp(`ZIP fallback failed: ${zipError.message}`));
    }

    throw new Error("Unsupported file container. Provide a macro-enabled Office document.");
}

function isZip(view) {
    if (view.byteLength < 4) return false;
    const sig = view.getUint32(0, true);
    return sig === 0x04034b50 || sig === 0x06054b50 || sig === 0x08074b50;
}

function isCompoundFile(view) {
    if (view.byteLength < 8) return false;
    const low = view.getUint32(0, true);
    const high = view.getUint32(4, true);
    return low === CFB_SIGNATURE_LOW && high === CFB_SIGNATURE_HIGH;
}

async function extractFromZip(buffer, log) {
    const zip = await JSZip.loadAsync(buffer);
    const fileList = Object.keys(zip.files);
    log.push(timestamp(`ZIP contains ${fileList.length} entries`));

    const vbaEntry = Object.values(zip.files).find((file) => /vbaproject\.bin$/i.test(file.name));
    if (!vbaEntry) {
        log.push(timestamp(`Sample files: ${fileList.slice(0, 10).join(", ")}`));
        log.push(timestamp("No vbaProject.bin found in archive."));
        return { modules: [], rawCode: "" };
    }

    const bin = await vbaEntry.async("arraybuffer");
    log.push(timestamp(`Found VBA storage at ${vbaEntry.name} (${bin.byteLength} bytes)`));
    return extractFromCompound(bin, log);
}

function extractFromCompound(buffer, log) {
    const compound = new CompoundFile(buffer);
    const entries = compound.listEntries();
    log.push(timestamp(`Compound file has ${entries.length} entries`));

    const moduleOffsets = new Map();
    const dirEntry = entries.find((entry) => entry.fullPath && /\/vba\/dir$/i.test(entry.fullPath));
    if (dirEntry) {
        const dirData = compound.readStream(dirEntry);
        if (dirData && dirData.length) {
            try {
                const dirBytes = decompressModuleToBytes(dirData, log);
                const dirModules = parseDirStream(dirBytes, log);
                dirModules.forEach((mod) => {
                    const keys = new Set();
                    if (mod.streamName) keys.add(mod.streamName.toLowerCase());
                    if (mod.name) keys.add(mod.name.toLowerCase());
                    keys.forEach((key) => moduleOffsets.set(key, mod.textOffset || 0));
                });
                log.push(timestamp(`Dir stream provided offsets for ${dirModules.length} module(s)`));
            } catch (error) {
                log.push(timestamp(`Failed to parse dir stream: ${error.message}`));
            }
        }
    } else {
        log.push(timestamp("No dir stream found in VBA project"));
    }

    const modules = [];

    for (const entry of entries) {
        if (!entry.fullPath) continue;
        if (entry.objectType !== 2) continue;
        if (!/\/vba\//i.test(entry.fullPath)) continue;
        if (/\b(dir|_vba_project)$/i.test(entry.name)) continue;

        log.push(timestamp(`Found potential module stream: ${entry.fullPath}`));

        const data = compound.readStream(entry);
        if (!data.length) {
            log.push(timestamp("  Stream is empty"));
            continue;
        }

        const lowerName = entry.name.toLowerCase();
        let mapOffset = moduleOffsets.has(lowerName) ? moduleOffsets.get(lowerName) : null;
        if (mapOffset === null || mapOffset === undefined || mapOffset < 0) {
            mapOffset = extractModuleOffsetFromStream(data, entry.name, log);
            if (typeof mapOffset === "number") {
                log.push(timestamp(`  Derived offset ${mapOffset} from module stream header`));
            }
        }
        let extractedSource = "";

        const dataPreview = Array.from(data.slice(0, Math.min(64, data.length)))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join(" ");
        log.push(timestamp(`  Module stream (${data.length} bytes) starts: ${dataPreview}`));

        const offsetCandidates = buildOffsetCandidates(data, mapOffset, entry.name, log);

        for (const candidate of offsetCandidates) {
            const { offset, source } = candidate;
            if (offset >= data.length) continue;

            try {
                const sourceBytes = offset > 0 ? data.subarray(offset) : data;
                const decompressedBytes = decompressModuleToBytes(sourceBytes, log);
                const decoded = decodeToText(decompressedBytes);
                const cleaned = extractVbaSourceFromDecompressed(decoded);
                if (isLikelyVbaSource(cleaned)) {
                    extractedSource = cleaned;
                    log.push(timestamp(`  Decompressed module using ${source} offset ${offset}`));
                    break;
                }
                log.push(timestamp(`  Offset ${offset} (${source}) did not look like VBA code`));
            } catch (error) {
                log.push(timestamp(`  Decompression failed at offset ${offset}: ${error.message}`));
            }
        }

        if (!isLikelyVbaSource(extractedSource)) {
            const sourceBytes = typeof mapOffset === "number" && mapOffset >= 0 && mapOffset < data.length ? data.subarray(mapOffset) : data;
            const decompressedBytes = decompressModuleToBytes(sourceBytes, log);
            const decoded = decodeToText(decompressedBytes);
            const cleaned = extractVbaSourceFromDecompressed(decoded);
            if (isLikelyVbaSource(cleaned)) {
                log.push(timestamp("  Detected uncompressed VBA code"));
                extractedSource = cleaned;
            } else {
                log.push(timestamp("  Falling back to brute-force scan for compressed chunks..."));
                extractedSource = bruteForceDecompressModule(data, log);
            }
        }

        if (!isLikelyVbaSource(extractedSource)) {
            const plain = extractPlainTextFromStream(data);
            if (isLikelyVbaSource(plain)) {
                log.push(timestamp("  Recovered VBA by scanning raw stream"));
                extractedSource = plain;
            }
        }

        if (isLikelyVbaSource(extractedSource)) {
            modules.push({ name: entry.name, source: extractedSource });
            log.push(timestamp(`  Extracted ${extractedSource.length} chars of VBA code`));
        } else {
            log.push(timestamp("  No valid VBA code found"));
        }
    }

    modules.sort((a, b) => a.name.localeCompare(b.name));
    log.push(timestamp(`Extracted ${modules.length} module(s) from VBA project.`));
    const rawCode = modules.map((m) => `''' Module: ${m.name} '''\n${m.source}`).join("\n\n");
    return { modules, rawCode };
}

function parseDirStream(data, log) {
    const preview = Array.from(data.slice(0, Math.min(32, data.length)))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(" ");
    log.push(timestamp(`Dir stream: ${data.length} bytes, starts: ${preview}`));

    const reader = createDirStreamReader(data);
    const modules = [];

    const warnValue = (label, expected, actual) => {
        if (expected !== undefined && actual !== expected) {
            log.push(timestamp(`${label} expected 0x${expected.toString(16)} but got 0x${actual.toString(16)}`));
        }
    };

    const skipRecordPayload = (label, expectedId, expectedSize) => {
        const id = reader.readUint16();
        warnValue(`${label}_Id`, expectedId, id);
        const size = reader.readUint32();
        if (expectedSize !== undefined) {
            warnValue(`${label}_Size`, expectedSize, size);
        }
        reader.skip(size);
    };

    try {
        skipRecordPayload("PROJECTSYSKIND", 0x0001, 0x0004);

        let nextId = reader.readUint16();
        let nextSize = reader.readUint32();
        if (nextId === 0x004a) {
            warnValue("PROJECTCOMPATVERSION_Size", 0x0004, nextSize);
            reader.skip(nextSize);
            nextId = reader.readUint16();
            nextSize = reader.readUint32();
        }
        warnValue("PROJECTLCID_Id", 0x0002, nextId);
        warnValue("PROJECTLCID_Size", 0x0004, nextSize);
        reader.skip(nextSize);

        skipRecordPayload("PROJECTLCIDINVOKE", 0x0014, 0x0004);
        skipRecordPayload("PROJECTCODEPAGE", 0x0003, 0x0002);

        let recordId = reader.readUint16();
        warnValue("PROJECTNAME_Id", 0x0004, recordId);
        const projectNameSize = reader.readUint32();
        const projectName = reader.readBytes(projectNameSize);
        log.push(timestamp(`Project name bytes: ${projectNameSize}`));

        recordId = reader.readUint16();
        warnValue("PROJECTDOCSTRING_Id", 0x0005, recordId);
        const docStringSize = reader.readUint32();
        reader.skip(docStringSize);
        const docStringReserved = reader.readUint16();
        warnValue("PROJECTDOCSTRING_Reserved", 0x0040, docStringReserved);
        const docStringUnicodeSize = reader.readUint32();
        reader.skip(docStringUnicodeSize);

        recordId = reader.readUint16();
        warnValue("PROJECTHELPFILEPATH_Id", 0x0006, recordId);
        const helpFile1Size = reader.readUint32();
        reader.skip(helpFile1Size);
        const helpReserved = reader.readUint16();
        warnValue("PROJECTHELPFILEPATH_Reserved", 0x003d, helpReserved);
        const helpFile2Size = reader.readUint32();
        reader.skip(helpFile2Size);

        skipRecordPayload("PROJECTHELPCONTEXT", 0x0007, 0x0004);
        skipRecordPayload("PROJECTLIBFLAGS", 0x0008, 0x0004);

        const projectVersionId = reader.readUint16();
        warnValue("PROJECTVERSION_Id", 0x0009, projectVersionId);
        const projectVersionReserved = reader.readUint32();
        warnValue("PROJECTVERSION_Reserved", 0x0004, projectVersionReserved);
        reader.skip(6);

        const projectConstantsId = reader.readUint16();
        warnValue("PROJECTCONSTANTS_Id", 0x000c, projectConstantsId);
        const constSize = reader.readUint32();
        reader.skip(constSize);
        const constReserved = reader.readUint16();
        warnValue("PROJECTCONSTANTS_Reserved", 0x003c, constReserved);
        const constUnicodeSize = reader.readUint32();
        reader.skip(constUnicodeSize);

        let pendingId = null;
        while (true) {
            const checkId = pendingId !== null ? pendingId : reader.readUint16();
            pendingId = null;
            if (checkId === 0x000f) {
                break;
            }

            switch (checkId) {
                case 0x0016: {
                    const nameSize = reader.readUint32();
                    reader.skip(nameSize);
                    const reserved = reader.readUint16();
                    if (reserved === 0x003e) {
                        const unicodeSize = reader.readUint32();
                        reader.skip(unicodeSize);
                    } else {
                        pendingId = reserved;
                    }
                    break;
                }
                case 0x0033: {
                    const libIdSize = reader.readUint32();
                    reader.skip(libIdSize);
                    break;
                }
                case 0x002f: {
                    reader.skip(4); // SizeTwiddled (ignored)
                    const libIdTwiddledSize = reader.readUint32();
                    reader.skip(libIdTwiddledSize);
                    reader.skip(4); // reserved1
                    reader.skip(2); // reserved2
                    let reserved3Candidate = reader.readUint16();
                    if (reserved3Candidate === 0x0016) {
                        const extNameSize = reader.readUint32();
                        reader.skip(extNameSize);
                        const extReserved = reader.readUint16();
                        if (extReserved === 0x003e) {
                            const unicodeSize = reader.readUint32();
                            reader.skip(unicodeSize);
                            reserved3Candidate = reader.readUint16();
                        } else {
                            reserved3Candidate = extReserved;
                        }
                    }
                    warnValue("REFERENCECONTROL_Reserved3", 0x0030, reserved3Candidate);
                    const sizeExtended = reader.readUint32();
                    const sizeLibIdExtended = reader.readUint32();
                    reader.skip(sizeLibIdExtended);
                    reader.skip(4); // reserved4
                    reader.skip(2); // reserved5
                    reader.skip(16); // originaltypelib
                    reader.skip(4); // cookie
                    break;
                }
                case 0x000d: {
                    reader.skip(4); // size
                    const libIdSize = reader.readUint32();
                    reader.skip(libIdSize);
                    reader.skip(4); // reserved1
                    reader.skip(2); // reserved2
                    break;
                }
                case 0x000e: {
                    reader.skip(4); // size
                    const absoluteSize = reader.readUint32();
                    reader.skip(absoluteSize);
                    const relativeSize = reader.readUint32();
                    reader.skip(relativeSize);
                    reader.skip(4); // major version
                    reader.skip(2); // minor version
                    break;
                }
                default:
                    throw new Error(`Unknown REFERENCE record id 0x${checkId.toString(16)}`);
            }
        }

        const projectModulesSize = reader.readUint32();
        warnValue("PROJECTMODULES_Size", 0x0002, projectModulesSize);
        const moduleCount = reader.readUint16();
        const cookieId = reader.readUint16();
        warnValue("PROJECTMODULES_ProjectCookieRecord_Id", 0x0013, cookieId);
        const cookieSize = reader.readUint32();
        warnValue("PROJECTMODULES_ProjectCookieRecord_Size", 0x0002, cookieSize);
        reader.skip(cookieSize);

        log.push(timestamp(`Dir stream declares ${moduleCount} module(s)`));
        for (let index = 0; index < moduleCount; index += 1) {
            const module = readModuleRecord(reader, log);
            if (module) {
                modules.push(module);
            }
        }
    } catch (error) {
        log.push(timestamp(`Failed while parsing dir stream: ${error.message}`));
    }

    log.push(timestamp(`Parsed ${modules.length} module(s)`));
    return modules;
}

function createDirStreamReader(data) {
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    let offset = 0;
    const ensure = (bytes) => {
        if (offset + bytes > view.byteLength) {
            throw new Error("dir stream truncated");
        }
    };
    return {
        readUint16() {
            ensure(2);
            const value = view.getUint16(offset, true);
            offset += 2;
            return value;
        },
        readUint32() {
            ensure(4);
            const value = view.getUint32(offset, true);
            offset += 4;
            return value;
        },
        readBytes(length) {
            ensure(length);
            const slice = new Uint8Array(view.buffer, view.byteOffset + offset, length);
            offset += length;
            return new Uint8Array(slice);
        },
        skip(length) {
            ensure(length);
            offset += length;
        }
    };
}

function readModuleRecord(reader, log) {
    const decodeAscii = (bytes) => decodeToText(bytes).replace(/\0/g, "").trim();
    const moduleId = reader.readUint16();
    if (moduleId !== 0x0019) {
        throw new Error(`Unexpected module record id 0x${moduleId.toString(16)}`);
    }
    const nameSize = reader.readUint32();
    const module = { name: "", streamName: "", textOffset: 0 };
    module.name = decodeAscii(reader.readBytes(nameSize));
    log.push(timestamp(`Found module name: "${module.name}"`));

    const readSectionId = () => {
        try {
            return reader.readUint16();
        } catch (error) {
            return null;
        }
    };

    let sectionId = readSectionId();
    while (sectionId !== null && sectionId !== 0x002b) {
        switch (sectionId) {
            case 0x0047: {
                const unicodeSize = reader.readUint32();
                reader.skip(unicodeSize);
                break;
            }
            case 0x001a: {
                const streamNameSize = reader.readUint32();
                module.streamName = decodeAscii(reader.readBytes(streamNameSize));
                log.push(timestamp(`Module "${module.name}" stream: ${module.streamName}`));
                const reserved = reader.readUint16();
                if (reserved !== 0x0032) {
                    log.push(timestamp(`Unexpected MODULESTREAMNAME reserved value 0x${reserved.toString(16)}`));
                }
                const unicodeSize = reader.readUint32();
                reader.skip(unicodeSize);
                break;
            }
            case 0x001c: {
                const docSize = reader.readUint32();
                reader.skip(docSize);
                const reserved = reader.readUint16();
                if (reserved !== 0x0048) {
                    log.push(timestamp(`Unexpected MODULEDOCSTRING reserved value 0x${reserved.toString(16)}`));
                }
                const unicodeSize = reader.readUint32();
                reader.skip(unicodeSize);
                break;
            }
            case 0x0031: {
                const size = reader.readUint32();
                if (size >= 4) {
                    module.textOffset = reader.readUint32();
                    if (size > 4) {
                        reader.skip(size - 4);
                    }
                } else {
                    reader.skip(size);
                }
                log.push(timestamp(`Module "${module.name}" offset: ${module.textOffset}`));
                break;
            }
            case 0x001e:
            case 0x002c:
            case 0x0021:
            case 0x0022:
            case 0x0025:
            case 0x0028: {
                const size = reader.readUint32();
                reader.skip(size);
                break;
            }
            default: {
                const size = reader.readUint32();
                reader.skip(size);
                break;
            }
        }
        sectionId = readSectionId();
    }

    if (sectionId === 0x002b) {
        reader.skip(4);
    }

    return module;
}

function buildOffsetCandidates(data, mapOffset, moduleName, log) {
    const candidates = [];
    if (typeof mapOffset === "number" && mapOffset >= 0 && mapOffset < data.length) {
        candidates.push({ source: "dir", offset: mapOffset });
    }
    const scanOffsets = scanModuleCompressedOffsets(data, moduleName, log);
    scanOffsets.forEach((offset, index) => {
        candidates.push({ source: `scan#${index + 1}`, offset });
    });
    candidates.push({ source: "default", offset: 0 });
    candidates.push({ source: "heuristic", offset: 3 });
    candidates.push({ source: "heuristic", offset: 7 });
    candidates.push({ source: "heuristic", offset: 9 });
    candidates.push({ source: "heuristic", offset: 12 });
    candidates.push({ source: "heuristic", offset: 16 });
    return candidates;
}

function scanModuleCompressedOffsets(data, moduleName, log, limit = 8) {
    const offsets = [];
    const maxScan = Math.min(data.length, 262144);
    for (let offset = 0; offset < maxScan - 4; offset += 1) {
        if (data[offset] !== 0x01) continue;
        if (offset + 3 >= data.length) break;
        const header = data[offset + 1] | (data[offset + 2] << 8);
        const signature = (header >> 12) & 0x07;
        if (signature !== 0b011) continue;
        const chunkSize = (header & 0x0fff) + 3;
        const chunkEnd = offset + 2 + chunkSize;
        if (chunkEnd > data.length) continue;
        offsets.push(offset);
        if (offsets.length >= limit) break;
    }
    if (offsets.length) {
        log.push(timestamp(`  Found ${offsets.length} candidate chunk offset(s) for ${moduleName}`));
    }
    return offsets;
}

function bruteForceDecompressModule(data, log) {
    for (let offset = 0; offset < data.length; offset += 1) {
        if (data[offset] !== 0x01) continue;
        const sourceData = data.subarray(offset);
        const text = decompressModule(sourceData, log);
        const cleaned = extractVbaSourceFromDecompressed(text);
        if (isLikelyVbaSource(cleaned)) {
            log.push(timestamp(`  Brute-force decompression succeeded at offset ${offset}`));
            return cleaned;
        }
    }
    return "";
}

function extractPlainTextFromStream(data) {
    if (!data || !data.length) return "";
    const decoded = decodeToText(data);
    return extractVbaSourceFromDecompressed(decoded);
}

function extractModuleOffsetFromStream(data, moduleName, log) {
    if (!data || data.length < 32) {
        return null;
    }
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    let offset = 0;
    for (let record = 0; record < 64 && offset + 6 <= data.length; record += 1) {
        const recordId = view.getUint16(offset, true);
        const recordSize = view.getUint32(offset + 2, true);
        const dataStart = offset + 6;
        const dataEnd = dataStart + recordSize;
        if (recordId === 0x0031 && recordSize >= 4) {
            const moduleOffset = view.getUint32(dataStart, true);
            if (moduleOffset >= 0 && moduleOffset < data.length) {
                return moduleOffset;
            }
        }
        if (recordId === 0x002b) {
            break;
        }
        if (recordSize < 0 || dataEnd > data.length) {
            log.push(timestamp(`  Module header record overflow while scanning ${moduleName}`));
            break;
        }
        offset = dataEnd;
    }
    return null;
}

function isLikelyVbaSource(text) {
    if (!text || text.length < 10) return false;
    if (!/[a-z]/i.test(text)) return false;
    const keywords = [
        /Attribute\s+VB_Name/i,
        /\bSub\s+\w+/i,
        /\bFunction\s+\w+/i,
        /\bEnd\s+Sub/i,
        /\bMsgBox/i,
        /\bDim\s+\w+/i
    ];
    if (!keywords.some((regex) => regex.test(text))) {
        return false;
    }
    const controlChars = text.match(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g);
    if (controlChars && controlChars.length > text.length / 4) {
        return false;
    }
    return true;
}

function decompressModule(buffer, log) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);

    const sample = bytes.slice(0, Math.min(100, bytes.length));
    let printableCount = 0;
    for (let i = 0; i < sample.length; i += 1) {
        if ((sample[i] >= 32 && sample[i] <= 126) || sample[i] === 9 || sample[i] === 10 || sample[i] === 13) {
            printableCount += 1;
        }
    }
    if (sample.length && printableCount / sample.length > 0.8) {
        return decodeToText(bytes);
    }

    if (bytes.length < 3 || bytes[0] !== 0x01) {
        return decodeToText(bytes);
    }

    let offset = 1;
    let bestResult = "";

    while (offset + 6 <= bytes.length) {
        const recordId = bytes[offset] | (bytes[offset + 1] << 8);
        const recordSize =
            bytes[offset + 2] |
            ((bytes[offset + 3] || 0) << 8) |
            ((bytes[offset + 4] || 0) << 16) |
            ((bytes[offset + 5] || 0) << 24);
        offset += 6;

        if (recordSize <= 0 || recordSize > bytes.length || offset + recordSize > bytes.length) {
            break;
        }

        const recordData = bytes.subarray(offset, offset + recordSize);
        try {
            const decompressed = decompressVbaContainer(recordData);
            const text = decodeToText(Uint8Array.from(decompressed));
            if (text.length > bestResult.length && /[a-zA-Z]{3,}/.test(text)) {
                bestResult = text;
            }
        } catch (error) {
            // ignore
        }

        offset += recordSize;
    }

    return bestResult || decodeToText(bytes);
}

function decompressModuleData(bytes) {
    const decompressed = decompressVbaContainer(bytes);
    return Array.from(decompressed);
}

function decompressModuleToBytes(buffer, log) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    const preview = Array.from(bytes.slice(0, Math.min(16, bytes.length)))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(" ");
    log.push(timestamp(`Decompressing ${bytes.length} bytes: ${preview}`));
    const result = decompressVbaContainer(bytes, log);
    const resultPreview = Array.from(result.slice(0, Math.min(16, result.length)))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(" ");
    log.push(timestamp(`Decompressed to ${result.length} bytes: ${resultPreview}`));
    return result;
}

function decompressVbaContainer(data, log) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (!bytes.length) return Uint8Array.from([]);
    if (bytes[0] !== 0x01) {
        return bytes;
    }

    const decompressed = [];
    let compressedCurrent = 1;

    while (compressedCurrent < bytes.length) {
        const compressedChunkStart = compressedCurrent;
        if (compressedCurrent + 2 > bytes.length) break;
        const header = bytes[compressedCurrent] | (bytes[compressedCurrent + 1] << 8);
        compressedCurrent += 2;

        const chunkSize = (header & 0x0fff) + 3;
        const chunkSignature = (header >> 12) & 0x07;
        const isCompressed = (header >> 15) & 0x01;

        if (chunkSignature !== 0b011) {
            if (log) {
                log.push(timestamp(`Invalid chunk signature 0b${chunkSignature.toString(2).padStart(3, "0")}`));
            }
            break;
        }

        const chunkEnd = Math.min(bytes.length, compressedChunkStart + chunkSize);
        if (!isCompressed) {
            const rawLength = Math.min(4096, chunkEnd - compressedCurrent);
            for (let i = 0; i < rawLength; i += 1) {
                decompressed.push(bytes[compressedCurrent++]);
            }
            compressedCurrent = chunkEnd;
            continue;
        }

        const decompressedChunkStart = decompressed.length;
        while (compressedCurrent < chunkEnd) {
            const flagByte = bytes[compressedCurrent++];
            for (let bitIndex = 0; bitIndex < 8; bitIndex += 1) {
                if (compressedCurrent >= chunkEnd) break;
                const flagBit = (flagByte >> bitIndex) & 1;
                if (flagBit === 0) {
                    decompressed.push(bytes[compressedCurrent++]);
                } else {
                    if (compressedCurrent + 1 >= chunkEnd) {
                        compressedCurrent = chunkEnd;
                        break;
                    }
                    const copyToken = bytes[compressedCurrent] | (bytes[compressedCurrent + 1] << 8);
                    compressedCurrent += 2;
                    const { lengthMask, offsetMask, bitCount } = copyTokenHelper(
                        decompressed.length,
                        decompressedChunkStart
                    );
                    const length = (copyToken & lengthMask) + 3;
                    const temp1 = copyToken & offsetMask;
                    const temp2 = 16 - bitCount;
                    const offset = (temp1 >> temp2) + 1;
                    const copySource = decompressed.length - offset;
                    if (copySource < 0) {
                        return Uint8Array.from(decompressed);
                    }
                    for (let i = 0; i < length; i += 1) {
                        decompressed.push(decompressed[copySource + i]);
                    }
                }
            }
        }
        compressedCurrent = chunkEnd;
    }

    return Uint8Array.from(decompressed);
}

function copyTokenHelper(decompressedCurrent, decompressedChunkStart) {
    let difference = decompressedCurrent - decompressedChunkStart;
    if (difference < 1) {
        difference = 1;
    }
    let bitCount = Math.ceil(Math.log2(difference));
    if (!Number.isFinite(bitCount)) {
        bitCount = 0;
    }
    bitCount = Math.max(bitCount, 4);
    const lengthMask = 0xffff >>> bitCount;
    const offsetMask = (~lengthMask) & 0xffff;
    return { lengthMask, offsetMask, bitCount };
}

function extractVbaSourceFromDecompressed(text) {
    if (!text) return "";

        let cleaned = text.replace(/\r/g, "\n").replace(/[\n\r]+/g, "\n");
    cleaned = cleaned.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, "");
    cleaned = cleaned.replace(/[\u2028\u2029]/g, "\n");
    const highByteRatio = cleaned.split("").filter((ch) => ch.charCodeAt(0) > 0xff).length / Math.max(1, cleaned.length);
    if (highByteRatio > 0.4) {
        cleaned = cleaned.replace(/[^\x09\x0A\x0D\x20-\x7E]/g, "");
    } else {
        cleaned = cleaned.replace(/[\u0080-\u009f]/g, "");
    }
        cleaned = cleaned.replace(/\n{3,}/g, "\n\n");
        cleaned = cleaned.replace(/[^\x09\x0A\x0D\x20-\x7E]/g, "");

        const sanitizedForFallback = cleaned;

        const attrIndex = cleaned.indexOf("Attribute VB_Name");
        const subMatch = cleaned.search(/\b(Sub|Function|Property)\b/i);
        let startIndex = -1;
        if (attrIndex !== -1) {
            startIndex = attrIndex;
        }
        if (subMatch !== -1) {
            startIndex = startIndex === -1 ? subMatch : Math.min(startIndex, subMatch);
        }
        if (startIndex > 0) {
            cleaned = cleaned.substring(startIndex);
        }

    const vbaPatterns = [
        /\bSub\s+\w+\s*\(/i,
        /\bFunction\s+\w+\s*\(/i,
        /\bPrivate\s+Sub\s+/i,
        /\bPublic\s+Sub\s+/i,
        /\bPrivate\s+Function\s+/i,
        /\bPublic\s+Function\s+/i,
        /\bDim\s+\w+\s+As\s+/i,
        /\bAttribute\s+VB_Name\s*=/i
    ];

    let bestMatch = -1;
    for (const pattern of vbaPatterns) {
        const match = cleaned.search(pattern);
        if (match !== -1 && (bestMatch === -1 || match < bestMatch)) {
            bestMatch = match;
        }
    }

    if (bestMatch > 0) {
        cleaned = cleaned.substring(bestMatch);
    }

    const lines = cleaned.split("\n");
    let firstGoodLine = 0;
    for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i].trim();
        if (!line) continue;
        if (/^(Attribute|Option|Sub|Function|Private|Public|Dim|Const|End)\b/i.test(line)) {
            firstGoodLine = i;
            break;
        }
    }

    if (firstGoodLine > 0) {
        cleaned = lines.slice(firstGoodLine).join("\n");
    }

    const dropLinePatterns = [
        /^Attribute\s+VB_Base/i,
        /^Attribute\s+VB_GlobalNameSpace/i,
        /^Attribute\s+VB_Creatable/i,
        /^Attribute\s+VB_PredeclaredId/i,
        /^Attribute\s+VB_Exposed/i
    ];

    const filteredLines = [];
    let codeStarted = false;
    cleaned
        .split("\n")
        .map((line) => line.replace(/[\u0000-\u001F\u007F]/g, "").replace(/[\s\u00A0]+$/g, ""))
        .forEach((line) => {
            const trimmed = line.trim();
            if (!trimmed) {
                if (filteredLines.length && filteredLines[filteredLines.length - 1] !== "") {
                    filteredLines.push("");
                }
                return;
            }
            if (dropLinePatterns.some((regex) => regex.test(trimmed))) {
                return;
            }
            const weirdChars = trimmed.replace(/[A-Za-z0-9_'"().,:=+\-/*&%<>#\s]/g, "");
            if (weirdChars.length > Math.max(2, Math.floor(trimmed.length * 0.3))) {
                return;
            }

            if (!codeStarted) {
                if (/^Attribute\s+VB_Name\b/i.test(trimmed)) {
                    filteredLines.push(trimmed);
                    return;
                }
                if (/^Option\b/i.test(trimmed)) {
                    filteredLines.push(trimmed);
                    return;
                }
                if (/^(Sub|Function|Property)\b/i.test(trimmed)) {
                    codeStarted = true;
                    filteredLines.push(trimmed);
                    return;
                }
                return;
            }

            filteredLines.push(trimmed);
        });

    cleaned = filteredLines.join("\n").replace(/\n{3,}/g, "\n\n").trim();

    if (!/\b(Sub|Function|Property)\b/i.test(cleaned)) {
        const attrMatch = sanitizedForFallback.match(/Attribute\s+VB_Name\s*=\s*"[^"]+"/i);
        const macroMatch = sanitizedForFallback.match(/\b(Sub|Function|Property)\b[\s\S]*/i);
        if (macroMatch) {
            const header = attrMatch ? `${attrMatch[0].trim()}\n\n` : "";
            return (header + macroMatch[0].trim()).trim();
        }
    }

    return cleaned;
}

function decodeToText(buffer) {
    if (!buffer || buffer.length === 0) {
        return "";
    }
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    const zeroPairs = Math.min(bytes.length / 2, 2000);
    let zeroCount = 0;
    for (let i = 1; i < zeroPairs * 2; i += 2) {
        if (bytes[i] === 0) {
            zeroCount += 1;
        }
    }
    if (zeroPairs > 0 && zeroCount / zeroPairs > 0.6) {
        try {
            return new TextDecoder("utf-16le", { fatal: false }).decode(bytes);
        } catch (error) {
            // fall through to latin decoder
        }
    }
    try {
        return latinDecoder.decode(bytes);
    } catch (error) {
        return new TextDecoder().decode(bytes);
    }
}
