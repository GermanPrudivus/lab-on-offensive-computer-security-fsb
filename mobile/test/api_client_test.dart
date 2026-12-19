import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:solana_wallet_lab/src/api_client.dart';

void main() {
  test('follows 308 redirect preserving POST method and body', () async {
    final target = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    target.listen((req) async {
      final bytes = await req.fold<List<int>>([], (a, b) => a..addAll(b));
      final body = utf8.decode(bytes);
      req.response.headers.contentType = ContentType.json;
      if (req.uri.path == '/api/v1/config') {
        req.response.write(jsonEncode({
          'cluster': 'devnet',
          'rpc_url': 'http://rpc',
          'allow_airdrop': true,
          'max_airdrop_sol': 2,
          'max_transfer_sol': 5,
        }));
      } else {
        req.response.write(jsonEncode({
          'signature': '${req.method}|$body',
          'confirmed': true,
          'confirmation_status': 'confirmed',
        }));
      }
      await req.response.close();
    });
    final redirect = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    redirect.listen((req) async {
      req.response.statusCode = 308;
      req.response.headers.set('Location', 'http://127.0.0.1:${target.port}${req.uri.path}');
      await req.response.close();
    });
    final client = LabApiClient('http://127.0.0.1:${redirect.port}');
    try {
      final config = await client.getConfig();
      expect(config.cluster, 'devnet');
      final result = await client.broadcast('dGVzdA==');
      expect(result.signature, startsWith('POST|'));
      expect(result.signature, contains('"transaction":"dGVzdA=="'));
      expect(result.confirmed, isTrue);
    } finally {
      await redirect.close(force: true);
      await target.close(force: true);
    }
  });
}
