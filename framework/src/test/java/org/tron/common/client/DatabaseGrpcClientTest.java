package org.tron.common.client;

import com.google.protobuf.ByteString;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import java.net.InetSocketAddress;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.tron.api.DatabaseGrpc;
import org.tron.api.GrpcAPI.NumberMessage;
import org.tron.core.net.BlockSizeLimitRule;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Transaction;

public class DatabaseGrpcClientTest {

  @Rule
  public final BlockSizeLimitRule blockSizeLimit = new BlockSizeLimitRule();

  private Server server;

  @Before
  public void startServer() throws Exception {
    // Returns a block whose transaction data has as many bytes as the requested number.
    server = NettyServerBuilder.forAddress(new InetSocketAddress("127.0.0.1", 0))
        .addService(new DatabaseGrpc.DatabaseImplBase() {
          @Override
          public void getBlockByNum(NumberMessage request, StreamObserver<Block> observer) {
            observer.onNext(blockWithData((int) request.getNum()));
            observer.onCompleted();
          }
        })
        .build()
        .start();
  }

  @After
  public void stopServer() {
    server.shutdownNow();
  }

  @Test(timeout = 60_000)
  public void responseLimitIsAtLeastTheGrpcDefault() {
    DatabaseGrpcClient client = new DatabaseGrpcClient("127.0.0.1", server.getPort());
    try {
      Assert.assertEquals(blockWithData(4_000_000), client.getBlock(4_000_000));
      assertTooLarge(client, 5_000_000);
    } finally {
      client.shutdown();
    }
  }

  @Test(timeout = 60_000)
  public void responseLimitIsReadWhenTheClientIsCreated() {
    DatabaseGrpcClient before = new DatabaseGrpcClient("127.0.0.1", server.getPort());
    blockSizeLimit.set(5_000_000);
    DatabaseGrpcClient after = new DatabaseGrpcClient("127.0.0.1:" + server.getPort());
    try {
      assertTooLarge(before, 5_000_000);
      Assert.assertEquals(blockWithData(5_000_000), after.getBlock(5_000_000));
      assertTooLarge(after, 5_001_000);
    } finally {
      before.shutdown();
      after.shutdown();
    }
  }

  private static void assertTooLarge(DatabaseGrpcClient client, int dataSize) {
    StatusRuntimeException e = Assert.assertThrows(StatusRuntimeException.class,
        () -> client.getBlock(dataSize));
    Assert.assertEquals(Status.Code.RESOURCE_EXHAUSTED, e.getStatus().getCode());
  }

  private static Block blockWithData(int size) {
    return Block.newBuilder().addTransactions(Transaction.newBuilder().setRawData(
        Transaction.raw.newBuilder().setData(ByteString.copyFrom(new byte[size])))).build();
  }
}
