package com.example.shop;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/files")
public class FileController {

    private static final Path INVOICE_DIR = Paths.get("/srv/shop/invoices").toAbsolutePath().normalize();
    private static final Path MANUAL_DIR = Paths.get("/srv/shop/manuals");

    @GetMapping("/invoice")
    public ResponseEntity<byte[]> invoice(@AuthenticationPrincipal LoginUser user, @RequestParam String name)
            throws IOException {
        Path file = INVOICE_DIR.resolve(user.getId() + "/" + name).normalize();
        if (!file.startsWith(INVOICE_DIR.resolve(String.valueOf(user.getId())))) {
            return ResponseEntity.badRequest().build();
        }
        return ResponseEntity.ok(Files.readAllBytes(file));
    }

    @GetMapping("/manual")
    public ResponseEntity<byte[]> manual(@RequestParam String name) throws IOException {
        Path file = MANUAL_DIR.resolve(name);
        return ResponseEntity.ok(Files.readAllBytes(file));
    }
}
