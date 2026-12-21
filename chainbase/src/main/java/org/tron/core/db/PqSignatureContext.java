package org.tron.core.db;

import org.tron.common.utils.Sha256Hash;
import org.tron.core.ChainBaseManager;
import org.tron.core.db2.core.Chainbase;
import org.tron.core.db2.core.Snapshot;

/**
 * The caller must hold the chain update lock until all readers have exited.
 * Snapshot roots are mutable when the revoking database flushes.
 */
public final class PqSignatureContext {

  private final Chainbase[] stores;
  private final Snapshot[] snapshots;
  private final Sha256Hash parentId;
  private final boolean active;

  public PqSignatureContext(ChainBaseManager manager, int layersToSkip) {
    stores = new Chainbase[]{
        (Chainbase) manager.getAccountIdIndexStore().getRevokingDB(),
        (Chainbase) manager.getAccountStore().getRevokingDB(),
        (Chainbase) manager.getDynamicPropertiesStore().getRevokingDB(),
        (Chainbase) manager.getPqPublicKeyStore().getRevokingDB()
    };
    snapshots = new Snapshot[stores.length];
    for (int i = 0; i < stores.length; i++) {
      Snapshot snapshot = stores[i].getHead();
      int skip = stores[i].getCursor() == Chainbase.Cursor.HEAD ? layersToSkip : 0;
      for (int layer = 0; layer < skip && !Snapshot.isRoot(snapshot); layer++) {
        snapshot = snapshot.getPrevious();
      }
      snapshots[i] = snapshot;
    }
    try (ReadScope ignored = open()) {
      parentId = manager.getDynamicPropertiesStore().getLatestBlockHeaderHash();
      active = manager.getDynamicPropertiesStore().supportPqPublicKeyRegistration();
    } catch (IllegalArgumentException e) {
      throw new IllegalStateException("Could not read parent snapshot metadata", e);
    }
  }

  public Sha256Hash getParentId() {
    return parentId;
  }

  public boolean isActive() {
    return active;
  }

  public ReadScope open() {
    return new ReadScope();
  }

  public final class ReadScope implements AutoCloseable {

    private final Snapshot[] previous = new Snapshot[stores.length];

    private ReadScope() {
      for (int i = 0; i < stores.length; i++) {
        previous[i] = stores[i].getReadSnapshot();
        stores[i].setReadSnapshot(snapshots[i]);
      }
    }

    @Override
    public void close() {
      for (int i = 0; i < stores.length; i++) {
        stores[i].setReadSnapshot(previous[i]);
      }
    }
  }
}
