import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'dns_resolver.dart';

class ApiException implements Exception {
  ApiException(this.message);
  final String message;
  @override
  String toString() => message;
}

class BalanceEntry {
  BalanceEntry({
    required this.pubkey,
    required this.lamports,
    required this.sol,
    required this.error,
  });

  final String pubkey;
  final int? lamports;
  final double? sol;
  final String? error;

  factory BalanceEntry.fromJson(Map<String, dynamic> json) => BalanceEntry(
        pubkey: (json['pubkey'] ?? '').toString(),
        lamports: (json['lamports'] as num?)?.toInt(),
        sol: (json['sol'] as num?)?.toDouble(),
        error: json['error']?.toString(),
      );
}

class LabConfig {
  LabConfig({
    required this.cluster,
    required this.rpcUrl,
    required this.allowAirdrop,
    required this.maxAirdropSol,
    required this.maxTransferSol,
  });

  final String cluster;
  final String rpcUrl;
  final bool allowAirdrop;
  final double maxAirdropSol;
  final double maxTransferSol;

  factory LabConfig.fromJson(Map<String, dynamic> json) => LabConfig(
        cluster: (json['cluster'] ?? 'devnet').toString(),
        rpcUrl: (json['rpc_url'] ?? '').toString(),
        allowAirdrop: json['allow_airdrop'] == true,
        maxAirdropSol: (json['max_airdrop_sol'] as num?)?.toDouble() ?? 2,
        maxTransferSol: (json['max_transfer_sol'] as num?)?.toDouble() ?? 5,
      );
}

class PreparedDisplay {
  PreparedDisplay({
    required this.title,
    required this.description,
    required this.to,
    required this.amount,
    required this.symbol,
    required this.fee,
  });

  final String title;
  final String description;
  final String to;
  final String amount;
  final String symbol;
  final String fee;

  factory PreparedDisplay.fromJson(Map<String, dynamic> json) => PreparedDisplay(
        title: (json['title'] ?? '').toString(),
        description: (json['description'] ?? '').toString(),
        to: (json['to'] ?? '').toString(),
        amount: (json['amount'] ?? '').toString(),
        symbol: (json['symbol'] ?? 'SOL').toString(),
        fee: (json['fee'] ?? '').toString(),
      );
}

class PreparedPayload {
  PreparedPayload({required this.message, required this.transaction});
  final String message;
  final String transaction;

  factory PreparedPayload.fromJson(Map<String, dynamic> json) => PreparedPayload(
        message: (json['message'] ?? '').toString(),
        transaction: (json['transaction'] ?? '').toString(),
      );
}

class PreparedTransaction {
  PreparedTransaction({
    required this.txId,
    required this.mode,
    required this.display,
    required this.payload,
  });

  final String txId;
  final String mode;
  final PreparedDisplay display;
  final PreparedPayload payload;

  factory PreparedTransaction.fromJson(Map<String, dynamic> json) =>
      PreparedTransaction(
        txId: (json['txId'] ?? '').toString(),
        mode: (json['mode'] ?? '').toString(),
        display: PreparedDisplay.fromJson(
          Map<String, dynamic>.from(json['display'] as Map? ?? const {}),
        ),
        payload: PreparedPayload.fromJson(
          Map<String, dynamic>.from(json['payload'] as Map? ?? const {}),
        ),
      );
}

class BroadcastResult {
  BroadcastResult({
    required this.signature,
    required this.confirmed,
    required this.confirmationStatus,
  });

  final String signature;
  final bool confirmed;
  final String confirmationStatus;

  factory BroadcastResult.fromJson(Map<String, dynamic> json) => BroadcastResult(
        signature: (json['signature'] ?? '').toString(),
        confirmed: json['confirmed'] == true,
        confirmationStatus: (json['confirmation_status'] ?? '').toString(),
      );
}

class LabApiClient {
  LabApiClient(this.baseUrl, {http.Client? client, String? dnsServer})
      : _dnsServer = dnsServer ?? defaultLabDnsServer,
        _client = client ??
            createLabHttpClient(
              apiHost: Uri.parse(baseUrl).host,
              dnsServer: dnsServer ?? defaultLabDnsServer,
            );

  String baseUrl;
  final String _dnsServer;
  http.Client _client;

  /// Drop keep-alive connections and force a fresh DNS query on reconnect.
  void reconnect() {
    try {
      _client.close();
    } catch (_) {}
    _client = createLabHttpClient(
      apiHost: Uri.parse(baseUrl).host,
      dnsServer: _dnsServer,
    );
  }

  Uri _uri(String path, [Map<String, String>? query]) {
    final base = baseUrl.trim().replaceAll(RegExp(r'/+$'), '');
    final uri = Uri.parse('$base$path');
    return query == null ? uri : uri.replace(queryParameters: query);
  }

  Future<Map<String, dynamic>> _request(
    String method,
    String path, {
    Map<String, String>? query,
    Map<String, dynamic>? body,
  }) async {
    try {
      var uri = _uri(path, query);
      late http.Response response;
      // Follow redirects manually so 307/308 preserve POST method/body
      // (HTTP entry -> HTTPS normal API; attacker returns 200 directly).
      for (var hop = 0; hop < 4; hop++) {
        if (method == 'GET') {
          response = await _client.get(uri).timeout(const Duration(seconds: 20));
        } else {
          response = await _client
              .post(
                uri,
                headers: const {'Content-Type': 'application/json'},
                body: jsonEncode(body ?? const {}),
              )
              .timeout(const Duration(seconds: 30));
        }
        if (const {301, 302, 303, 307, 308}.contains(response.statusCode)) {
          final location = response.headers['location'];
          if (location == null || location.isEmpty) break;
          uri = uri.resolve(location);
          continue;
        }
        break;
      }
      final decoded = response.body.isEmpty
          ? <String, dynamic>{}
          : Map<String, dynamic>.from(jsonDecode(response.body) as Map);
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw ApiException(
          (decoded['error'] ?? decoded['detail'] ?? 'HTTP ${response.statusCode}')
              .toString(),
        );
      }
      return decoded;
    } on ApiException {
      rethrow;
    } on TimeoutException {
      throw ApiException('API request timed out: $baseUrl');
    } catch (error) {
      throw ApiException('Cannot reach API at $baseUrl: $error');
    }
  }

  Future<LabConfig> getConfig() async {
    final json = await _request('GET', '/api/v1/config');
    return LabConfig.fromJson(json);
  }

  Future<List<BalanceEntry>> getBalances(List<String> pubkeys) async {
    if (pubkeys.isEmpty) return const [];
    final json = await _request(
      'GET',
      '/api/v1/balances',
      query: {'pubkeys': pubkeys.join(',')},
    );
    final raw = (json['balances'] as List? ?? const []);
    return raw
        .map((e) => BalanceEntry.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
  }

  Future<void> requestAirdrop(String pubkey, double sol) async {
    await _request('POST', '/api/v1/airdrop', body: {'pubkey': pubkey, 'sol': sol});
  }

  Future<PreparedTransaction> prepareTransaction({
    required String sender,
    required String receiver,
    required double amountSol,
  }) async {
    final json = await _request(
      'POST',
      '/api/v1/tx/prepare',
      body: {
        'sender': sender,
        'receiver': receiver,
        'amount_sol': amountSol,
      },
    );
    return PreparedTransaction.fromJson(json);
  }

  Future<BroadcastResult> broadcast(String transactionBase64) async {
    final json = await _request(
      'POST',
      '/api/v1/tx/broadcast',
      body: {'transaction': transactionBase64, 'confirm': true},
    );
    return BroadcastResult.fromJson(json);
  }
}
