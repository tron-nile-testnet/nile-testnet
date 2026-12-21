package org.tron.core.actuator;

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import org.tron.common.crypto.pqc.PQSchemeRegistry;
import org.tron.common.math.StrictMathWrapper;
import org.tron.common.utils.DecodeUtil;
import org.tron.core.capsule.AccountCapsule;
import org.tron.core.capsule.PqPublicKeyCapsule;
import org.tron.core.capsule.TransactionResultCapsule;
import org.tron.core.exception.BalanceInsufficientException;
import org.tron.core.exception.ContractExeException;
import org.tron.core.exception.ContractValidateException;
import org.tron.core.store.AccountStore;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.core.store.PqPublicKeyStore;
import org.tron.protos.Protocol.AccountType;
import org.tron.protos.Protocol.PqPublicKeyRecord;
import org.tron.protos.Protocol.Transaction.Contract.ContractType;
import org.tron.protos.Protocol.Transaction.Result.code;
import org.tron.protos.contract.AccountContract.AccountCreateContract;
import org.tron.protos.contract.AccountContract.PqPublicKeyRegisterContract;

public class PqPublicKeyRegisterActuator extends AbstractActuator {

  public PqPublicKeyRegisterActuator() {
    super(ContractType.PqPublicKeyRegisterContract, PqPublicKeyRegisterContract.class);
  }

  private PqPublicKeyRegisterContract registration() throws InvalidProtocolBufferException {
    return any.unpack(PqPublicKeyRegisterContract.class);
  }

  @Override
  public ByteString getOwnerAddress() throws InvalidProtocolBufferException {
    return registration().getOwnerAddress();
  }

  @Override
  public boolean validate() throws ContractValidateException {
    DynamicPropertiesStore properties = chainBaseManager.getDynamicPropertiesStore();
    if (!properties.supportPqPublicKeyRegistration() || contract.getPermissionId() != 0) {
      throw new ContractValidateException(
          "PQ registration requires activation and Owner permission");
    }
    try {
      PqPublicKeyRegisterContract request = registration();
      byte[] ownerAddress = request.getOwnerAddress().toByteArray();
      byte[] signerAddress = request.getSignerAddress().toByteArray();
      byte[] publicKey = request.getPublicKey().toByteArray();
      if (!DecodeUtil.addressValid(ownerAddress) || !DecodeUtil.addressValid(signerAddress)
          || !PQSchemeRegistry.isRegistrablePublicKey(request.getScheme(), publicKey)
          || !request.getSignerAddress().equals(ByteString.copyFrom(
              PQSchemeRegistry.computeAddress(request.getScheme(), publicKey)))) {
        throw new ContractValidateException("Invalid PQ registration address or public key");
      }
      AccountCapsule owner = chainBaseManager.getAccountStore().get(ownerAddress);
      if (owner == null) {
        throw new ContractValidateException("PQ registration owner account does not exist");
      }
      PqPublicKeyRecord existing = chainBaseManager.getPqPublicKeyStore().find(signerAddress);
      if (existing != null) {
        throw new ContractValidateException(existing.equals(record(request))
            ? "PQ public key is already registered" : "Conflicting PQ public key binding");
      }
      if (owner.getBalance() < fee(signerAddress)) {
        throw new ContractValidateException("Insufficient balance for PQ registration");
      }
      return true;
    } catch (InvalidProtocolBufferException | ArithmeticException e) {
      throw new ContractValidateException(e.getMessage());
    }
  }

  @Override
  public boolean execute(Object result) throws ContractExeException {
    TransactionResultCapsule receipt = (TransactionResultCapsule) result;
    AccountStore accounts = chainBaseManager.getAccountStore();
    DynamicPropertiesStore properties = chainBaseManager.getDynamicPropertiesStore();
    PqPublicKeyStore registry = chainBaseManager.getPqPublicKeyStore();
    long fee = 0;
    try {
      PqPublicKeyRegisterContract request = registration();
      byte[] ownerAddress = request.getOwnerAddress().toByteArray();
      byte[] signerAddress = request.getSignerAddress().toByteArray();
      fee = fee(signerAddress);
      AccountCapsule owner = accounts.get(ownerAddress);
      adjustBalance(accounts, owner, -fee);
      if (properties.supportBlackHoleOptimization()) {
        properties.burnTrx(fee);
      } else {
        adjustBalance(accounts, accounts.getBlackhole(), fee);
      }
      if (!accounts.has(signerAddress)) {
        AccountCreateContract create = AccountCreateContract.newBuilder()
            .setAccountAddress(request.getSignerAddress()).setType(AccountType.Normal).build();
        accounts.put(signerAddress, new AccountCapsule(create,
            properties.getLatestBlockHeaderTimestamp(), properties.getAllowMultiSign() == 1,
            properties));
      }
      registry.put(signerAddress, new PqPublicKeyCapsule(record(request)));
      receipt.setStatus(fee, code.SUCESS);
      return true;
    } catch (InvalidProtocolBufferException | BalanceInsufficientException
        | ArithmeticException e) {
      receipt.setStatus(fee, code.FAILED);
      throw new ContractExeException(e.getMessage());
    }
  }

  @Override
  public long calcFee() {
    try {
      return fee(registration().getSignerAddress().toByteArray());
    } catch (InvalidProtocolBufferException e) {
      throw new IllegalArgumentException("Invalid PQ registration contract", e);
    }
  }

  private long fee(byte[] signerAddress) {
    DynamicPropertiesStore properties = chainBaseManager.getDynamicPropertiesStore();
    long fee = properties.getPqPublicKeyRegistrationFee();
    if (!chainBaseManager.getAccountStore().has(signerAddress)) {
      fee = StrictMathWrapper.addExact(fee, properties.getCreateNewAccountFeeInSystemContract());
    }
    return fee;
  }

  private static PqPublicKeyRecord record(PqPublicKeyRegisterContract request) {
    return PqPublicKeyRecord.newBuilder().setScheme(request.getScheme())
        .setPublicKey(request.getPublicKey()).build();
  }
}
