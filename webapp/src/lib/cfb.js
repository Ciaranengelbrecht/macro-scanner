const HEADER_SIGNATURE = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const END_OF_CHAIN = 0xfffffffe;
const FREE_SECTOR = 0xffffffff;
const DIFAT_SECTOR = 0xfffffffc;
const FAT_SECTOR = 0xfffffffd;
const HEADER_LENGTH = 512;

const textDecoder = new TextDecoder("utf-16le");

function bytesEqual(view, signature) {
  for (let i = 0; i < signature.length; i += 1) {
    if (view.getUint8(i) !== signature[i]) {
      return false;
    }
  }
  return true;
}

function sanitizeIndex(idx) {
  return idx === -1 || idx === FREE_SECTOR ? -1 : idx;
}

class DirectoryEntry {
  constructor(fields) {
    Object.assign(this, fields);
    this.fullPath = undefined;
  }
}

export class CompoundFile {
  constructor(buffer) {
    this.buffer = buffer;
    this.view = new DataView(buffer);
    if (!bytesEqual(this.view, HEADER_SIGNATURE)) {
      throw new Error("Invalid compound file signature.");
    }
    this.header = this.parseHeader();
    this.sectorSize = 1 << this.header.sectorShift;
    this.miniSectorSize = 1 << this.header.miniSectorShift;
    this.totalSectors = Math.max(
      0,
      Math.floor((buffer.byteLength - HEADER_LENGTH) / this.sectorSize)
    );
    this.fat = this.buildFat();
    this.miniFat = this.buildMiniFat();
    this.directoryEntries = this.buildDirectory();
    this.rootEntry = this.directoryEntries.find((entry) => entry.objectType === 5);
    this.miniStreamCache = null;
    this.pathMap = new Map();
    this.assignPaths();
  }

  parseHeader() {
    return {
      sectorShift: this.view.getUint16(30, true),
      miniSectorShift: this.view.getUint16(32, true),
      numberOfDirectorySectors: this.view.getUint32(40, true),
      numberOfFATSectors: this.view.getUint32(44, true),
      firstDirectorySectorLocation: this.view.getInt32(48, true),
      miniStreamCutoffSize: this.view.getUint32(56, true),
      firstMiniFatSectorLocation: this.view.getInt32(60, true),
      numberOfMiniFatSectors: this.view.getUint32(64, true),
      firstDifatSectorLocation: this.view.getInt32(68, true),
      numberOfDifatSectors: this.view.getUint32(72, true),
      difat: Array.from({ length: 109 }, (_, i) => this.view.getInt32(76 + i * 4, true)),
    };
  }

  buildFat() {
    const difat = [];
    for (const entry of this.header.difat) {
      if (entry >= 0) {
        difat.push(entry);
      }
    }

    let nextDifatSector = this.header.firstDifatSectorLocation;
    for (let i = 0; i < this.header.numberOfDifatSectors && nextDifatSector >= 0; i += 1) {
      const data = this.readRawSector(nextDifatSector);
      const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
      const entriesPerSector = this.sectorSize / 4 - 1;
      for (let j = 0; j < entriesPerSector; j += 1) {
        const value = dv.getInt32(j * 4, true);
        if (value >= 0) {
          difat.push(value);
        }
      }
      nextDifatSector = dv.getInt32(this.sectorSize - 4, true);
    }

    const fat = [];
    for (const sectorIndex of difat) {
      if (sectorIndex < 0) continue;
      const data = this.readRawSector(sectorIndex);
      const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
      for (let i = 0; i < this.sectorSize / 4; i += 1) {
        fat.push(dv.getInt32(i * 4, true));
      }
    }
    return fat;
  }

  buildMiniFat() {
    const miniFat = [];
    let sector = this.header.firstMiniFatSectorLocation;
    for (let i = 0; i < this.header.numberOfMiniFatSectors && sector >= 0; i += 1) {
      const data = this.readRawSector(sector);
      const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
      for (let j = 0; j < this.sectorSize / 4; j += 1) {
        miniFat.push(dv.getInt32(j * 4, true));
      }
      sector = this.fat[sector];
    }
    return miniFat;
  }

  buildDirectory() {
    const chain = this.getSectorChain(this.header.firstDirectorySectorLocation);
    const directory = [];
    if (chain.length === 0) {
      return directory;
    }
    const buffer = new Uint8Array(chain.length * this.sectorSize);
    chain.forEach((sectorIndex, idx) => {
      buffer.set(this.readRawSector(sectorIndex), idx * this.sectorSize);
    });
    const entrySize = 128;
    const entries = buffer.length / entrySize;
    for (let i = 0; i < entries; i += 1) {
      const offset = i * entrySize;
      const nameLength = buffer[offset + 64] | (buffer[offset + 65] << 8);
      const nameBytes = buffer.subarray(offset, offset + Math.max(0, nameLength - 2));
      let name = "";
      if (nameBytes.length > 0) {
        name = textDecoder.decode(nameBytes).replace(/\u0000+$/, "");
      }
      const objectType = buffer[offset + 66];
      const leftSibling = sanitizeIndex(new DataView(buffer.buffer, buffer.byteOffset + offset + 68, 4).getInt32(0, true));
      const rightSibling = sanitizeIndex(new DataView(buffer.buffer, buffer.byteOffset + offset + 72, 4).getInt32(0, true));
      const child = sanitizeIndex(new DataView(buffer.buffer, buffer.byteOffset + offset + 76, 4).getInt32(0, true));
      const startSector = new DataView(buffer.buffer, buffer.byteOffset + offset + 116, 4).getInt32(0, true);
      const sizeLow = new DataView(buffer.buffer, buffer.byteOffset + offset + 120, 4).getUint32(0, true);
      const sizeHigh = new DataView(buffer.buffer, buffer.byteOffset + offset + 124, 4).getUint32(0, true);
      const streamSize = sizeHigh * 0x100000000 + sizeLow;
      directory.push(
        new DirectoryEntry({
          name,
          objectType,
          leftSibling,
          rightSibling,
          child,
          startSector,
          streamSize,
        })
      );
    }
    return directory;
  }

  assignPaths() {
    const root = this.rootEntry || this.directoryEntries[0];
    if (!root) {
      return;
    }
    root.fullPath = root.name || "Root Entry";
    this.pathMap.set(root.fullPath.toLowerCase(), root);

    const traverse = (entryIndex, parentPath) => {
      if (entryIndex === -1 || entryIndex >= this.directoryEntries.length) {
        return;
      }
      const entry = this.directoryEntries[entryIndex];
      traverse(entry.leftSibling, parentPath);
      if (entry.name) {
        entry.fullPath = parentPath ? `${parentPath}/${entry.name}` : entry.name;
        this.pathMap.set(entry.fullPath.toLowerCase(), entry);
      }
      if (entry.child !== -1) {
        traverse(entry.child, entry.fullPath || parentPath);
      }
      traverse(entry.rightSibling, parentPath);
    };

    traverse(root.child, root.fullPath);
  }

  getEntryByPath(path) {
    if (!path) return undefined;
    return this.pathMap.get(path.toLowerCase());
  }

  listEntries() {
    return this.directoryEntries;
  }

  readStream(entry) {
    if (!entry || entry.startSector < 0 || entry.streamSize === 0) {
      return new Uint8Array();
    }
    const useMini = entry.objectType !== 5 && entry.streamSize < this.header.miniStreamCutoffSize;
    return useMini ? this.readMiniStream(entry.startSector, entry.streamSize) : this.readFatStream(entry.startSector, entry.streamSize);
  }

  readFatStream(startSector, size) {
    if (startSector < 0) return new Uint8Array();
    const chain = this.getSectorChain(startSector);
    if (chain.length === 0) return new Uint8Array();
    const buffer = new Uint8Array(chain.length * this.sectorSize);
    chain.forEach((sectorIndex, idx) => {
      buffer.set(this.readRawSector(sectorIndex), idx * this.sectorSize);
    });
    return buffer.slice(0, size);
  }

  ensureMiniStream() {
    if (this.miniStreamCache) {
      return this.miniStreamCache;
    }
    if (!this.rootEntry || this.rootEntry.startSector < 0) {
      this.miniStreamCache = new Uint8Array();
    } else {
      this.miniStreamCache = this.readFatStream(this.rootEntry.startSector, this.rootEntry.streamSize);
    }
    return this.miniStreamCache;
  }

  readMiniStream(startSector, size) {
    const miniStream = this.ensureMiniStream();
    if (miniStream.length === 0 || startSector < 0) {
      return new Uint8Array();
    }
    const chunks = [];
    let remaining = size;
    let sector = startSector;
    while (sector !== END_OF_CHAIN && remaining > 0) {
      const start = sector * this.miniSectorSize;
      const slice = miniStream.subarray(start, start + this.miniSectorSize);
      chunks.push(slice);
      remaining -= this.miniSectorSize;
      sector = this.miniFat[sector] ?? END_OF_CHAIN;
    }
    if (chunks.length === 0) return new Uint8Array();
    const buffer = new Uint8Array(chunks.length * this.miniSectorSize);
    chunks.forEach((chunk, idx) => buffer.set(chunk, idx * this.miniSectorSize));
    return buffer.slice(0, size);
  }

  getSectorChain(startSector) {
    const chain = [];
    let current = startSector;
    const seen = new Set();
    while (current !== undefined && current !== END_OF_CHAIN && current !== FREE_SECTOR && current >= 0 && current < this.fat.length) {
      if (seen.has(current)) {
        break;
      }
      seen.add(current);
      chain.push(current);
      current = this.fat[current];
    }
    return chain;
  }

  readRawSector(sectorIndex) {
    if (sectorIndex < 0) {
      return new Uint8Array();
    }
    const offset = HEADER_LENGTH + sectorIndex * this.sectorSize;
    return new Uint8Array(this.buffer, offset, Math.min(this.sectorSize, this.buffer.byteLength - offset));
  }
}
