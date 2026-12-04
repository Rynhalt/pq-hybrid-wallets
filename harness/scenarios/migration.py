"""Part D: migration from an EOA before ECDSA compromise."""

from ..contracts import Contract
from . import ETHER, Context, scenario
from ..chain import RpcError

### SCENARIO I: EOA funds migrate to hybrid wallet before Q-day ###
@scenario(
    "partD_before_qday_hybrid",
    "Hybrid",
    "EOA funds migrate to a hybrid wallet before compromise",
)
def before_qday_hybrid(ctx: Context) -> None:
    owner = ctx.owner #EOA holding the funds
    ks = ctx.owner_pq() #owner's Lamport keystore, so manages multiple key pairs
    
    ### Part 1 ###
    #deploy Lamport verifier
    
    verifier = Contract.deploy(
        ctx.chain, #local Anvil chain
        ctx.deployer, #test account for deployer
        "LamportVerifier", #deploy contract
        file="Verifier", #find in Verfier.sol
    )
    
    #verifier.address is address of deployed LamportVerifier.
    #wallet.address is address of hybrid wallet (so the new owner of the funds)
    
    ### Part 2 ###
    #deploy hybrid wallet
    
    initial_commitment = ctx.commit(ks, 0) #commitment of Lamport pk for wallet

    wallet = Contract.deploy(
        ctx.chain,
        ctx.deployer,
        "HybridWallet",
        "constructor(address,address,bytes32)",
        owner.address, #whose ECDSA sig is required
        verifier.address, #where Lamport sigs are verified
        initial_commitment, #which Lamport pk is valid for the wallet
        value=0, #wallet starts empty
    )
    
    ctx.check( #check that wallet has balance 0
        ctx.chain.balance(wallet.address) == 0,
        "wallet should start empty",
    )
    
    ### Part 3 ###
    #migrate funds from EOA to hybrid wallet
    
    tx_hash = ctx.chain.send(
        owner, #EOA account
        wallet.address, #wallet where funds are sent
        value= 5 * ETHER, #amount to send (gas not included in value)
        #5 * ETHER is 5*10^18 wei, which is 5 ETH
    )
    row = ctx.record("migrate 5 ETH from EOA", "owner", tx_hash)
    #ctx.record() records the result, if it succeeded, and how much gas it used
    
    ctx.check(row.success, "migration should succeed") #check that migration succeeded
    
    ctx.check( #check that amount is correct
        ctx.chain.balance(wallet.address) == 5 * ETHER,
        "wallet should have 5 ETH after migration",
    )
    
    #check that the registered commitment is still the same in wallet
    #deposit of funds shouldn;t change registered commitment
        
    ctx.check( #check that commitment is still same
        initial_commitment == wallet.call("pqCommitment()(bytes32)"), #read the stored commitment from wallet
        "wallet should still have the same commitment after migration",
    )
    
    ### Part 4 ###
    #withdraw 1 ETH to Bob to show they are usable
    
    next_commitment = ctx.commit(ks, 1) #prepare next key commitment for next Lamport key pair

    digest = wallet.call( #call wallet to get digest of withdrawal request (which needs to be signed)
        "digest(address,uint256,bytes32)(bytes32)",
        ctx.bob.address, #receiver of withdrawal
        str(ETHER), #amount
        next_commitment,
    )
    
    #prepare off chain signatures
    pq_signature, public_key = ctx.pq_sign(ks, 0, digest) #uses lamport key pair (256 secrets selected using k0) to sign digest, returns pk too
    ecdsa_signature = owner.sign_digest(digest) #sign digest with ECDSA of owner of EOA
    
    bob_before = ctx.chain.balance(ctx.bob.address) #save curr balance for later check

    tx_hash = wallet.send(
        owner, #EOA owner, signer of tx
        "withdraw(address,uint256,bytes32,bytes,bytes32[256],bytes32[2][256])",
        ctx.bob.address, #receiver
        str(ETHER), #amount
        next_commitment, #c1 (for example)
        ecdsa_signature, #ecdsa sig 
        pq_signature, #pq signature for Lamport verification
        public_key, #PK0 (for example)
    )
    row = ctx.record("withdraw 1 ETH after migration", "owner", tx_hash)
    
    ctx.check(row.success, "withdrawal should succeed")

    ctx.check(
        ctx.chain.balance(wallet.address) == 4 * ETHER,
        "wallet should have 4 ETH remaining", #no gas fee because it is paid by EOA owner, not wallet
    )

    ctx.check( #check that bob received exactly 1 ETH
        ctx.chain.balance(ctx.bob.address) - bob_before == ETHER,
        "Bob should receive exactly 1 ETH",
    )
    
    ctx.check( #check that registered commitment in wallet has changed to next one
        wallet.call("pqCommitment()(bytes32)") == next_commitment,
        "withdrawal should rotate the commitment to key 1",
    )
    
    ctx.check( #check that nonce has increased by 1 after withdrawal
        wallet.call("nonce()(uint256)") == "1",
        "nonce should be 1 after the withdrawal",
    )

#---------------------------------------------------------------------------------

### SCENARIO II: EOA tries to migrate funds after Q-day, so race condition ###
@scenario(
    "partD_after_qday_attacker_first",
    "Hybrid",
    "Attacker replaces a pending EOA migration after ECDSA compromise",
    no_mining=True, #pause mining (automatic block production) so attacker can front-run EOA migration
)
def after_qday_attacker_first(ctx: Context) -> None:
    owner = ctx.owner
    ks = ctx.owner_pq()
    
    ### Part 1 ###
    #deploy Lamport verifier
        
    verifier = Contract.deploy(
        ctx.chain, #local Anvil chain
        ctx.deployer, #test account for deployer
        "LamportVerifier", #deploy contract
        file="Verifier", #find in Verfier.sol
    )
        
    #verifier.address is address of deployed LamportVerifier.
    #wallet.address is address of hybrid wallet (so the new owner of the funds)
        
    ### Part 2 ###
    #deploy hybrid wallet
        
    initial_commitment = ctx.commit(ks, 0) #commitment of Lamport pk for wallet

    wallet = Contract.deploy(
        ctx.chain,
        ctx.deployer,
        "HybridWallet",
        "constructor(address,address,bytes32)",
        owner.address, #whose ECDSA sig is required
        verifier.address, #where Lamport sigs are verified
        initial_commitment, #which Lamport pk is valid for the wallet
        value=0, #wallet starts empty
    )
        
    ctx.check( #check that wallet has balance 0
        ctx.chain.balance(wallet.address) == 0,
        "wallet should start empty",
    )
        
    ### Part 3 ###
    #prepareowner migration, but pending (no mining) meaning attacker can front-run
    
    nonce = int( #get nonce of owner for next tx so attacker can use same nonce to front run
        ctx.chain.rpc("eth_getTransactionCount", owner.address, "latest"),
        16,
    )

    attacker_before = ctx.chain.balance(ctx.attacker.address) #save curr balance of attacker for later check

    owner_tx = ctx.chain.send( #send tx from owner to wallet using nonce, but pending since no mining
        owner, #EOA owner, signer of tx
        wallet.address, #receiver
        value= 5 * ETHER, #amount
        tip_gwei=1, #priority fee for tx ordering (used for front running scenarios)
        nonce=nonce, #nonce of tx
    )
    
    #not calling ctx.record yet because needs a "receipt", and tx is pending
    
    attacker_tx = ctx.chain.send( #send tx from "owner/attacker" to attacker wallet using same nonce as real owner
        owner, #EOA owner, signer of tx, in this case attacker is pretending to be owner using stolen ECDSA key
        ctx.attacker.address, #to send to attacker's wallet
        value= 5 * ETHER, #amount to send
        tip_gwei=50, #priority fee set much higher to ensure priority mining over owner's tx
        nonce=nonce, #same nonce as owner's to replace it in mempool
    )

    ctx.chain.mine() #mine a block to include tx with higher "tip"
    #if Anvil accepts the higher fee, it removes the owner's pending transaction.
    #mining then executes the attacker's transaction
    
    row = ctx.record( #record result of attacker tx
        "attacker replaces pending migration",
        "attacker",
        attacker_tx,
    )
    
    ### Part 4 ###
    #checks to see if attacker tx was successful and that hybrid wallet received nothing
    
    ctx.check(row.success, "attacker replacement should succeed")

    ctx.check(
        ctx.chain.balance(wallet.address) == 0,
        "hybrid wallet should receive no funds",
    )

    ctx.check(
        ctx.chain.balance(ctx.attacker.address) - attacker_before == 5 * ETHER,
        "attacker should receive 5 ETH",
    )

    ctx.check(
        ctx.chain.rpc("eth_getTransactionReceipt", owner_tx) is None,
        "replaced migration should have no receipt",
    )
    
    
#---------------------------------------------------------------------------------

### SCENARIO III: EOA manages to migrate funds after Q-day despite race condition ###
@scenario( #shows timing advantage, not a guarantee
    "partD_after_qday_owner_first",
    "Hybrid",
    "Migration confirms before attacker attempts a transfer with the same EOA nonce",
    no_mining=True,
)
def after_qday_owner_first(ctx: Context) -> None:
    owner = ctx.owner
    ks = ctx.owner_pq()
    
    ### Part 1 ###
    #deploy Lamport verifier
    
    verifier = Contract.deploy(
        ctx.chain, #local Anvil chain
        ctx.deployer, #test account for deployer
        "LamportVerifier", #deploy contract
        file="Verifier", #find in Verfier.sol
    )
    
    #verifier.address is address of deployed LamportVerifier.
    #wallet.address is address of hybrid wallet (so the new owner of the funds)
    
    ### Part 2 ###
    #deploy hybrid wallet
    
    initial_commitment = ctx.commit(ks, 0) #commitment of Lamport pk for wallet
    
    wallet = Contract.deploy(
        ctx.chain,
        ctx.deployer,
        "HybridWallet",
        "constructor(address,address,bytes32)",
        owner.address, #whose ECDSA sig is required
        verifier.address, #where Lamport sigs are verified
        initial_commitment, #which Lamport pk is valid for the wallet
        value=0, #wallet starts empty
    )
    
    ctx.check( #check that wallet has balance 0
        ctx.chain.balance(wallet.address) == 0,
        "wallet should start empty",
    )
    
    ### Part 3 ###
    #owner migration which is mined directly, so attacker can't front-run
    #this means that the nonce for example cannot be reused by attacker, because already mined and confirmed
    
    nonce = int( #get nonce of owner for next tx
        ctx.chain.rpc("eth_getTransactionCount", owner.address, "latest"),
        16,
    )

    owner_tx = ctx.chain.send( #send tx from owner to wallet using nonce
        owner, #EOA owner, signer of tx
        wallet.address, #receiver, hybrid wallet address
        value=5 * ETHER, #amount
        tip_gwei=1, #priority fee for tx ordering
        nonce=nonce, #nonce for tx
    )

    ctx.chain.mine() #mine a block to include tx, so confirmed before attacker can front-run

    row = ctx.record("migration confirms before attacker acts", "owner", owner_tx) #record of result of owner tx

    ctx.check(row.success, "migration should succeed") #check that migration was successful
    
    ctx.check( #check that hybrid waller has received the funds
        ctx.chain.balance(wallet.address) == 5 * ETHER,
        "hybrid wallet should receive 5 ETH",
    )
    
    ### Part 4 ###
    #attacker tries to front-run, but fails since nonce is already used by owner tx (consumed)
    
    try: #attempts the transfer
        ctx.chain.send( #send tx from "owner/attacker" to attacker wallet using same nonce as real owner
            owner, #EOA owner, signer of tx (here the attacker with stolen ECDSA key)
            ctx.attacker.address, #to send to attacker's wallet
            value= 5 * ETHER, #amount
            tip_gwei=50, #priority fee (should be useless here)
            nonce=nonce, #try with same nonce as owner's (but consumed already)
        )
    except RpcError as error: #handles the error if nonce is already used (expected)
        ctx.check( #check that error is nonce rejection
            "nonce too low" in str(error).lower(), #because should be the next one
            f"expected stale-nonce rejection, got: {error}",
        )
    else: #if no error occurs (fail for test)
        ctx.check(False, "already-used EOA nonce should be rejected")
    
    ctx.check( #check that hybrid wallet still has funds
        ctx.chain.balance(wallet.address) == 5 * ETHER,
        "migrated funds should remain in the hybrid wallet",
    )