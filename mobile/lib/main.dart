import 'dart:async';

import 'package:flutter/material.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'src/api_client.dart';
import 'src/signing.dart';
import 'src/wallet_store.dart';

const String _defaultApiUrl = String.fromEnvironment(
  'API_BASE_URL',
  defaultValue: 'http://api-lab.tera-finance.io',
);
const _apiUrlPrefKey = 'solana_wallet_lab.api_url';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const LabApp());
}

class LabApp extends StatelessWidget {
  const LabApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Solana Wallet Lab',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF1D4ED8)),
        useMaterial3: true,
      ),
      home: const WalletHomePage(),
    );
  }
}

class WalletHomePage extends StatefulWidget {
  const WalletHomePage({super.key});

  @override
  State<WalletHomePage> createState() => _WalletHomePageState();
}

class _WalletHomePageState extends State<WalletHomePage> {
  late LabApiClient _api;
  TextEditingController _apiUrlController = TextEditingController();
  final TextEditingController _amountController = TextEditingController(text: '0.01');

  LabWallets? _wallets;
  LabConfig? _config;
  Map<String, BalanceEntry> _balances = {};
  PreparedTransaction? _prepared;
  BroadcastResult? _result;
  String? _error;
  String _activity = 'Ready. Devnet only.';
  String? _busy;
  Timer? _pollTimer;

  String get _senderPubkey => _wallets?.sender.publicKey.toBase58() ?? '';
  String get _receiverPubkey => _wallets?.receiver.publicKey.toBase58() ?? '';

  @override
  void initState() {
    super.initState();
    _api = LabApiClient(_defaultApiUrl);
    _apiUrlController = TextEditingController(text: _defaultApiUrl);
    _bootstrap();
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _apiUrlController.dispose();
    _amountController.dispose();
    super.dispose();
  }

  Future<void> _bootstrap() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final storedUrl = prefs.getString(_apiUrlPrefKey);
      final url = (storedUrl == null || storedUrl.isEmpty) ? _defaultApiUrl : storedUrl;
      _api.baseUrl = url;
      _apiUrlController.text = url;
      final wallets = await loadOrCreateWallets();
      if (!mounted) return;
      setState(() => _wallets = wallets);
      await _loadConfig();
      _startPolling();
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    }
  }

  void _startPolling() {
    _pollTimer?.cancel();
    _pollTimer = Timer.periodic(const Duration(seconds: 5), (_) => _refreshBalances());
    _refreshBalances();
  }

  Future<void> _loadConfig() async {
    setState(() {
      _busy = 'config';
      _error = null;
    });
    try {
      final config = await _api.getConfig();
      if (!mounted) return;
      setState(() {
        _config = config;
        _activity = 'Connected: cluster=${config.cluster}';
      });
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    } finally {
      if (mounted) setState(() => _busy = null);
    }
  }

  Future<void> _refreshBalances() async {
    if (_wallets == null) return;
    try {
      final entries = await _api.getBalances([_senderPubkey, _receiverPubkey]);
      if (!mounted) return;
      setState(() {
        _balances = {for (final entry in entries) entry.pubkey: entry};
      });
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    }
  }

  Future<void> _saveApiUrl() async {
    final url = _apiUrlController.text.trim();
    if (url.isEmpty) return;
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_apiUrlPrefKey, url);
    _api.baseUrl = url;
    setState(() {
      _prepared = null;
      _result = null;
    });
    await _loadConfig();
    await _refreshBalances();
  }

  Future<void> _airdropSender() async {
    if (_wallets == null) return;
    setState(() {
      _busy = 'airdrop';
      _error = null;
    });
    try {
      await _api.requestAirdrop(_senderPubkey, 1.0);
      if (mounted) setState(() => _activity = 'Airdrop requested: +1 SOL to sender');
      await _refreshBalances();
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    } finally {
      if (mounted) setState(() => _busy = null);
    }
  }

  Future<void> _prepareTransaction() async {
    if (_wallets == null) return;
    final amount = double.tryParse(_amountController.text.trim());
    if (amount == null || amount <= 0) {
      setState(() => _error = 'Enter a positive SOL amount');
      return;
    }
    setState(() {
      _busy = 'prepare';
      _error = null;
      _result = null;
    });
    try {
      final prepared = await _api.prepareTransaction(
        sender: _senderPubkey,
        receiver: _receiverPubkey,
        amountSol: amount,
      );
      if (!mounted) return;
      setState(() {
        _prepared = prepared;
        _activity = 'Transaction prepared: ${prepared.txId}';
      });
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    } finally {
      if (mounted) setState(() => _busy = null);
    }
  }

  Future<void> _confirmAndSign() async {
    final prepared = _prepared;
    final wallets = _wallets;
    if (prepared == null || wallets == null) return;
    setState(() {
      _busy = 'confirm';
      _error = null;
    });
    try {
      final signed = await signPreparedMessage(
        prepared.payload.message,
        wallets.sender,
      );
      final result = await _api.broadcast(signed);
      if (!mounted) return;
      setState(() {
        _result = result;
        _prepared = null;
        _activity = result.confirmed
            ? 'Transaction confirmed'
            : 'Broadcast: ${result.confirmationStatus}';
      });
      await _refreshBalances();
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    } finally {
      if (mounted) setState(() => _busy = null);
    }
  }

  Future<void> _resetWallets() async {
    setState(() {
      _busy = 'reset';
      _error = null;
    });
    try {
      final wallets = await resetWallets();
      if (!mounted) return;
      setState(() {
        _wallets = wallets;
        _balances = {};
        _prepared = null;
        _result = null;
        _activity = 'Generated new sender and receiver wallets';
      });
      await _refreshBalances();
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    } finally {
      if (mounted) setState(() => _busy = null);
    }
  }

  String _balanceText(String pubkey) {
    final entry = _balances[pubkey];
    if (entry == null) return '…';
    if (entry.sol != null) return '${entry.sol!.toStringAsFixed(4)} SOL';
    return entry.error ?? 'unknown';
  }

  String _short(String value) =>
      value.length <= 18 ? value : '${value.substring(0, 8)}…${value.substring(value.length - 8)}';

  @override
  Widget build(BuildContext context) {
    final wallets = _wallets;
    return Scaffold(
      appBar: AppBar(title: const Text('Solana Wallet Lab')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Text(
              'Devnet lab wallet. Sender and receiver keys stay on this device.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 12),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text('Simulated API URL', style: TextStyle(fontWeight: FontWeight.bold)),
                    TextField(
                      controller: _apiUrlController,
                      autocorrect: false,
                      decoration: const InputDecoration(
                        hintText: 'http://api-lab.tera-finance.io',
                      ),
                    ),
                    const SizedBox(height: 8),
                    FilledButton(
                      onPressed: _busy == null ? _saveApiUrl : null,
                      child: const Text('Save & connect'),
                    ),
                    if (_config != null)
                      Padding(
                        padding: const EdgeInsets.only(top: 8),
                        child: Text(
                          'cluster=${_config!.cluster} · rpc=${_config!.rpcUrl}',
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                      ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 8),
            _WalletCard(
              title: 'Sender (victim)',
              pubkey: _senderPubkey,
              shortPubkey: _short(_senderPubkey),
              balance: _balanceText(_senderPubkey),
              action: (_config?.allowAirdrop == true && _busy == null)
                  ? FilledButton.tonal(
                      onPressed: _airdropSender,
                      child: Text(_busy == 'airdrop' ? 'Airdropping…' : 'Airdrop 1 SOL (devnet)'),
                    )
                  : null,
            ),
            _WalletCard(
              title: 'Receiver',
              pubkey: _receiverPubkey,
              shortPubkey: _short(_receiverPubkey),
              balance: _balanceText(_receiverPubkey),
            ),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton(
                onPressed: _busy == null ? _resetWallets : null,
                child: const Text('Regenerate sender/receiver wallets'),
              ),
            ),
            const SizedBox(height: 8),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text('Send via simulated API', style: TextStyle(fontWeight: FontWeight.bold)),
                    const SizedBox(height: 8),
                    TextField(
                      controller: _amountController,
                      keyboardType: const TextInputType.numberWithOptions(decimal: true),
                      decoration: const InputDecoration(labelText: 'Amount (SOL)'),
                    ),
                    const SizedBox(height: 8),
                    FilledButton(
                      onPressed: (wallets == null || _config == null || _busy != null)
                          ? null
                          : _prepareTransaction,
                      child: Text(_busy == 'prepare' ? 'Preparing…' : 'Request transaction from API'),
                    ),
                  ],
                ),
              ),
            ),
            if (_prepared != null)
              Card(
                color: Colors.amber.shade50,
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text('Wallet confirmation screen', style: TextStyle(fontWeight: FontWeight.bold)),
                      const SizedBox(height: 8),
                      Text(_prepared!.display.title, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
                      const SizedBox(height: 4),
                      Text(_prepared!.display.description),
                      const SizedBox(height: 8),
                      SelectableText('to: ${_prepared!.display.to}'),
                      const SizedBox(height: 8),
                      Text(
                        '${_prepared!.display.amount} ${_prepared!.display.symbol}',
                        style: const TextStyle(fontSize: 22, fontWeight: FontWeight.bold),
                      ),
                      Text(_prepared!.display.fee, style: Theme.of(context).textTheme.bodySmall),
                      const SizedBox(height: 10),
                      FilledButton(
                        onPressed: _busy == null ? _confirmAndSign : null,
                        child: Text(_busy == 'confirm' ? 'Signing & broadcasting…' : 'Confirm & sign'),
                      ),
                      TextButton(
                        onPressed: _busy == null ? () => setState(() => _prepared = null) : null,
                        child: const Text('Cancel'),
                      ),
                    ],
                  ),
                ),
              ),
            if (_result != null)
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text('Broadcast result', style: TextStyle(fontWeight: FontWeight.bold)),
                      const SizedBox(height: 6),
                      Text(_result!.confirmed ? 'Confirmed' : _result!.confirmationStatus),
                      const SizedBox(height: 6),
                      SelectableText('signature: ${_result!.signature}'),
                    ],
                  ),
                ),
              ),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(top: 10),
                child: Text(_error!, style: const TextStyle(color: Colors.red)),
              ),
            if (_busy != null)
              const Padding(
                padding: EdgeInsets.all(8),
                child: LinearProgressIndicator(),
              ),
            Padding(
              padding: const EdgeInsets.only(top: 10),
              child: Text(_activity, style: Theme.of(context).textTheme.bodySmall),
            ),
          ],
        ),
      ),
    );
  }
}

class _WalletCard extends StatelessWidget {
  const _WalletCard({
    required this.title,
    required this.pubkey,
    required this.shortPubkey,
    required this.balance,
    this.action,
  });

  final String title;
  final String pubkey;
  final String shortPubkey;
  final String balance;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(title, style: const TextStyle(fontWeight: FontWeight.bold)),
            const SizedBox(height: 4),
            SelectableText(shortPubkey, style: const TextStyle(fontFamily: 'monospace')),
            const SizedBox(height: 8),
            Text(balance, style: const TextStyle(fontSize: 22, fontWeight: FontWeight.bold)),
            if (action != null) Padding(padding: const EdgeInsets.only(top: 8), child: action!),
          ],
        ),
      ),
    );
  }
}
