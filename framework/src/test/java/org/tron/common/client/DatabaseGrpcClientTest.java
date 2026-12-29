package org.tron.common.client;

import static org.tron.core.Constant.ONE_THOUSAND;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;

import com.google.protobuf.ByteString;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import java.net.InetSocketAddress;
import org.junit.Assert;
import org.junit.Test;
import org.tron.api.DatabaseGrpc;
import org.tron.api.GrpcAPI.NumberMessage;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Transaction;

public class DatabaseGrpcClientTest {

  // Larger than the 4 MiB gRPC default for inbound messages.
  private static final int BLOCK_DATA_SIZE = 5_000_000;

  @Test(timeout = 60_000)
  public void responseLimitIsSetPerCall() throws Exception {
    Block block = Block.newBuilder().addTransactions(Transaction.newBuilder().setRawData(
        Transaction.raw.newBuilder().setData(ByteString.copyFrom(new byte[BLOCK_DATA_SIZE]))))
        .build();
    Assert.assertTrue(block.getSerializedSize() > 4 * 1024 * 1024);
    Server server = NettyServerBuilder.forAddress(new InetSocketAddress("127.0.0.1", 0))
        .addService(new DatabaseGrpc.DatabaseImplBase() {
          @Override
          public void getBlockByNum(NumberMessage request, StreamObserver<Block> observer) {
            observer.onNext(block);
            observer.onCompleted();
          }
        })
        .build()
        .start();
    try {
      DatabaseGrpcClient client = new DatabaseGrpcClient("127.0.0.1", server.getPort());
      try {
        // A 5 MB BLOCK_SIZE_LIMIT value lets the block through; the default value does not.
        Assert.assertEquals(block, client.getBlock(1, 5_000_000 + ONE_THOUSAND));
        StatusRuntimeException e = Assert.assertThrows(StatusRuntimeException.class,
            () -> client.getBlock(1, BLOCK_SIZE + ONE_THOUSAND));
        Assert.assertEquals(Status.Code.RESOURCE_EXHAUSTED, e.getStatus().getCode());
      } finally {
        client.shutdown();
      }
    } finally {
      server.shutdownNow();
    }
  }
}
