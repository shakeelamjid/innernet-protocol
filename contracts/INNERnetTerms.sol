// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import "./INNERnetSplit.sol";

/// @title Factory for INNERnet splits whose fee share is set in terms
/// @notice One deployment serves one app. The owner sets the fee share and the fee wallet
///         as often as it likes; each setting is a new term, in force from that moment for
///         splits created after it. A split is created for one term and one receiver and
///         can never change, so work that began under a term keeps that term's share.
///         Past terms can never be changed or removed. No share can exceed MAX_FEE_BPS.
///         Not upgradeable. No function can move, hold or redirect money.
contract INNERnetTermFactory {
    struct Term { uint64 start; uint16 feeBps; address feeRecipient; }

    uint16 public constant MAX_FEE_BPS = 1000;      // hard cap 10%, for every term, for ever

    address public owner;
    address public pendingOwner;
    Term[] private _terms;

    mapping(uint256 => mapping(address => address)) public splitAt;   // term => receiver => split
    mapping(address => bool) public isSplit;

    event TermPublished(uint256 indexed index, uint64 start, uint16 feeBps, address feeRecipient);
    event SplitCreated(uint256 indexed index, address indexed provider, address indexed split);
    event OwnerProposed(address indexed owner);
    event OwnerChanged(address indexed owner);

    error NotOwner();
    error AlreadyCreated();
    error NoSuchTerm();

    modifier onlyOwner() { if (msg.sender != owner) revert NotOwner(); _; }

    /// @param owner_ The wallet that may set terms. Named here, not taken from the deployer, so the
    ///               factory can be deployed through a deployment proxy by wallets that cannot create contracts directly.
    constructor(address owner_, address feeRecipient_, uint16 feeBps_) {
        if (owner_ == address(0)) revert INNERnetSplit.ZeroAddress();
        _check(feeRecipient_, feeBps_);
        owner = owner_;
        _terms.push(Term(uint64(block.timestamp), feeBps_, feeRecipient_));
        emit OwnerChanged(owner_);
        emit TermPublished(0, uint64(block.timestamp), feeBps_, feeRecipient_);
    }

    /// @notice Set the share and fee wallet for splits created from now on. Earlier terms and their splits are untouched.
    function publish(uint16 feeBps_, address feeRecipient_) external onlyOwner returns (uint256 index) {
        _check(feeRecipient_, feeBps_);
        _terms.push(Term(uint64(block.timestamp), feeBps_, feeRecipient_));
        index = _terms.length - 1;
        emit TermPublished(index, uint64(block.timestamp), feeBps_, feeRecipient_);
    }

    function proposeOwner(address next) external onlyOwner { pendingOwner = next; emit OwnerProposed(next); }

    function acceptOwner() external {
        if (msg.sender != pendingOwner) revert NotOwner();
        owner = msg.sender;
        pendingOwner = address(0);
        emit OwnerChanged(msg.sender);
    }

    function termCount() external view returns (uint256) { return _terms.length; }

    function term(uint256 index) public view returns (uint64 start, uint16 bps, address recipient) {
        if (index >= _terms.length) revert NoSuchTerm();
        Term storage t = _terms[index];
        return (t.start, t.feeBps, t.feeRecipient);
    }

    /// @notice The term in force now: the latest one.
    function termIndex() public view returns (uint256) { return _terms.length - 1; }

    // The same names the fixed factory has, answering for the term in force now.
    function feeBps() external view returns (uint16) { return _terms[termIndex()].feeBps; }
    function feeRecipient() external view returns (address) { return _terms[termIndex()].feeRecipient; }
    function splitOf(address provider) external view returns (address) { return splitAt[termIndex()][provider]; }
    function predict(address provider) external view returns (address) { return predictAt(termIndex(), provider); }
    function create(address provider) external returns (address) { return createAt(termIndex(), provider); }

    /// @notice Create the split that pays `provider` under a term. Anyone may call; the money can only go to `provider`.
    function createAt(uint256 index, address provider) public returns (address split) {
        (, uint16 bps, address recipient) = term(index);
        if (splitAt[index][provider] != address(0)) revert AlreadyCreated();
        split = address(new INNERnetSplit{salt: _salt(index, provider)}(provider, recipient, bps));
        splitAt[index][provider] = split;
        isSplit[split] = true;
        emit SplitCreated(index, provider, split);
    }

    /// @notice The address createAt(index, provider) gives, before or after it is created.
    function predictAt(uint256 index, address provider) public view returns (address) {
        (, uint16 bps, address recipient) = term(index);
        bytes32 codeHash = keccak256(abi.encodePacked(type(INNERnetSplit).creationCode, abi.encode(provider, recipient, bps)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), _salt(index, provider), codeHash)))));
    }

    function _salt(uint256 index, address provider) private pure returns (bytes32) { return keccak256(abi.encode(index, provider)); }

    function _check(address recipient, uint16 bps) private pure {
        if (recipient == address(0)) revert INNERnetSplit.ZeroAddress();
        if (bps > MAX_FEE_BPS) revert INNERnetSplit.FeeTooHigh();
    }
}
