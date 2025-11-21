#!/usr/bin/env python3
"""
Программа для подбора пароля к 7z архиву
"""

import sys
import argparse
import itertools
import string
from pathlib import Path
from typing import Generator, Optional

try:
    import py7zr
except ImportError:
    print("Ошибка: библиотека py7zr не установлена.")
    print("Установите её командой: pip install py7zr")
    sys.exit(1)


class BruteForce7z:
    def __init__(self, archive_path: str, verbose: bool = True):
        """
        Инициализация брутфорсера
        
        Args:
            archive_path: путь к 7z архиву
            verbose: выводить ли информацию о прогрессе
        """
        self.archive_path = Path(archive_path)
        if not self.archive_path.exists():
            raise FileNotFoundError(f"Архив не найден: {archive_path}")
        
        self.verbose = verbose
        self.attempts = 0
        self.found_password = None

    def test_password(self, password: str) -> bool:
        """
        Проверяет пароль, пытаясь открыть архив
        
        Args:
            password: пароль для проверки
            
        Returns:
            True если пароль правильный, False иначе
        """
        self.attempts += 1
        try:
            with py7zr.SevenZipFile(self.archive_path, mode='r', password=password) as archive:
                # Пытаемся прочитать список файлов
                archive.getnames()
                return True
        except py7zr.exceptions.PasswordRequired:
            return False
        except (py7zr.exceptions.Bad7zFile, py7zr.exceptions.DecompressionError):
            # Неправильный пароль обычно вызывает Bad7zFile или DecompressionError
            # из-за невозможности расшифровать данные
            return False
        except Exception as e:
            # Другие ошибки могут означать, что пароль правильный, но есть другие проблемы
            # Или наоборот - неправильный пароль
            error_msg = str(e).lower()
            if any(keyword in error_msg for keyword in ["password", "wrong", "decrypt", "crc", "invalid"]):
                return False
            # Если это другая ошибка (например, поврежденный архив), 
            # считаем что пароль может быть правильным, но лучше перехватить это выше
            # Для безопасности возвращаем False при неизвестных ошибках
            return False

    def brute_force_from_wordlist(self, wordlist_path: str) -> Optional[str]:
        """
        Подбор пароля из словаря
        
        Args:
            wordlist_path: путь к файлу со словарем паролей
            
        Returns:
            Найденный пароль или None
        """
        wordlist_file = Path(wordlist_path)
        if not wordlist_file.exists():
            raise FileNotFoundError(f"Файл словаря не найден: {wordlist_path}")
        
        if self.verbose:
            print(f"Загрузка словаря из {wordlist_path}...")
        
        with open(wordlist_file, 'r', encoding='utf-8', errors='ignore') as f:
            passwords = [line.strip() for line in f if line.strip()]
        
        if self.verbose:
            print(f"Загружено {len(passwords)} паролей из словаря")
            print("Начинаю подбор пароля...\n")
        
        for password in passwords:
            if self.verbose and self.attempts % 100 == 0:
                progress = (self.attempts / len(passwords)) * 100
                print(f"Попытка #{self.attempts}/{len(passwords)} ({progress:.1f}%)...", end='\r')
            
            if self.test_password(password):
                self.found_password = password
                if self.verbose:
                    print(f"\n✓ Пароль найден после {self.attempts} попыток!")
                    print(f"Пароль: {password}")
                return password
        
        if self.verbose:
            print(f"\n✗ Пароль не найден. Проверено {self.attempts} вариантов.")
        return None

    def generate_passwords(self, min_length: int, max_length: int, 
                          charset: str = string.ascii_letters + string.digits) -> Generator[str, None, None]:
        """
        Генератор паролей заданной длины
        
        Args:
            min_length: минимальная длина пароля
            max_length: максимальная длина пароля
            charset: набор символов для генерации
            
        Yields:
            Сгенерированные пароли
        """
        for length in range(min_length, max_length + 1):
            for password in itertools.product(charset, repeat=length):
                yield ''.join(password)

    def brute_force_generate(self, min_length: int = 1, max_length: int = 6,
                            charset: str = string.ascii_letters + string.digits) -> Optional[str]:
        """
        Подбор пароля путем генерации всех возможных комбинаций
        
        Args:
            min_length: минимальная длина пароля
            max_length: максимальная длина пароля
            charset: набор символов для генерации
            
        Returns:
            Найденный пароль или None
        """
        if self.verbose:
            print(f"Генерация паролей длиной от {min_length} до {max_length} символов")
            print(f"Используемый набор символов: {charset[:50]}...")
            total_combinations = sum(len(charset)**i for i in range(min_length, max_length + 1))
            print(f"Всего комбинаций: {total_combinations:,}")
            print("Начинаю подбор пароля...\n")
        
        for password in self.generate_passwords(min_length, max_length, charset):
            if self.verbose and self.attempts % 1000 == 0:
                print(f"Попытка #{self.attempts}...", end='\r')
            
            if self.test_password(password):
                self.found_password = password
                if self.verbose:
                    print(f"\n✓ Пароль найден после {self.attempts} попыток!")
                    print(f"Пароль: {password}")
                return password
        
        if self.verbose:
            print(f"\n✗ Пароль не найден. Проверено {self.attempts} вариантов.")
        return None

    def brute_force_custom(self, passwords: list) -> Optional[str]:
        """
        Подбор пароля из пользовательского списка
        
        Args:
            passwords: список паролей для проверки
            
        Returns:
            Найденный пароль или None
        """
        if self.verbose:
            print(f"Проверка {len(passwords)} пользовательских паролей...\n")
        
        for password in passwords:
            if self.verbose:
                progress = ((self.attempts + 1) / len(passwords)) * 100
                print(f"Попытка #{self.attempts + 1}/{len(passwords)} ({progress:.1f}%)...", end='\r')
            
            if self.test_password(password):
                self.found_password = password
                if self.verbose:
                    print(f"\n✓ Пароль найден после {self.attempts} попыток!")
                    print(f"Пароль: {password}")
                return password
        
        if self.verbose:
            print(f"\n✗ Пароль не найден. Проверено {self.attempts} вариантов.")
        return None


def main():
    parser = argparse.ArgumentParser(
        description='Программа для подбора пароля к 7z архиву',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры использования:

1. Подбор из словаря:
   python bruteforce_7z.py archive.7z --wordlist passwords.txt

2. Генерация паролей (от 1 до 4 символов, только цифры):
   python bruteforce_7z.py archive.7z --generate --min-length 1 --max-length 4 --charset 0123456789

3. Генерация паролей (от 3 до 5 символов, буквы и цифры):
   python bruteforce_7z.py archive.7z --generate --min-length 3 --max-length 5

4. Проверка конкретных паролей:
   python bruteforce_7z.py archive.7z --passwords "password123" "qwerty" "admin"

ВНИМАНИЕ: Используйте только для восстановления доступа к вашим собственным архивам!
        """
    )
    
    parser.add_argument('archive', help='Путь к 7z архиву')
    parser.add_argument('--wordlist', '-w', help='Путь к файлу со словарем паролей')
    parser.add_argument('--generate', '-g', action='store_true', 
                       help='Генерировать пароли автоматически')
    parser.add_argument('--min-length', type=int, default=1,
                       help='Минимальная длина пароля (по умолчанию: 1)')
    parser.add_argument('--max-length', type=int, default=6,
                       help='Максимальная длина пароля (по умолчанию: 6)')
    parser.add_argument('--charset', default=string.ascii_letters + string.digits,
                       help='Набор символов для генерации (по умолчанию: буквы и цифры)')
    parser.add_argument('--passwords', '-p', nargs='+',
                       help='Список паролей для проверки')
    parser.add_argument('--quiet', '-q', action='store_true',
                       help='Не выводить информацию о прогрессе')
    
    args = parser.parse_args()
    
    try:
        bf = BruteForce7z(args.archive, verbose=not args.quiet)
        
        if args.wordlist:
            result = bf.brute_force_from_wordlist(args.wordlist)
        elif args.generate:
            result = bf.brute_force_generate(args.min_length, args.max_length, args.charset)
        elif args.passwords:
            result = bf.brute_force_custom(args.passwords)
        else:
            print("Ошибка: необходимо указать один из режимов:")
            print("  --wordlist: использовать словарь")
            print("  --generate: генерировать пароли")
            print("  --passwords: проверить конкретные пароли")
            sys.exit(1)
        
        if result:
            sys.exit(0)
        else:
            sys.exit(1)
            
    except KeyboardInterrupt:
        print("\n\nПрервано пользователем.")
        if 'bf' in locals() and bf.attempts > 0:
            print(f"Проверено {bf.attempts} паролей.")
        sys.exit(130)
    except Exception as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
