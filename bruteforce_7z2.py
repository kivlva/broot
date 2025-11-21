#!/usr/bin/env python3
"""
Программа для подбора пароля к 7z архиву
"""

import sys
import argparse
import itertools
import string
from pathlib import Path
from typing import Generator, Optional, List, Tuple
from multiprocessing import cpu_count
from concurrent.futures import ProcessPoolExecutor, as_completed
import time

try:
    import py7zr
except ImportError:
    print("Ошибка: библиотека py7zr не установлена.")
    print("Установите её командой: pip install py7zr")
    sys.exit(1)


def test_password_worker(args: Tuple[str, str]) -> Tuple[str, bool]:
    """
    Функция-воркер для проверки пароля в отдельном процессе
    
    Args:
        args: кортеж (путь к архиву, пароль)
        
    Returns:
        кортеж (пароль, True если правильный, False иначе)
    """
    archive_path, password = args
    try:
        archive_file = Path(archive_path)
        if not archive_file.exists():
            return (password, False)
        with py7zr.SevenZipFile(archive_path, mode='r', password=password) as archive:
            archive.getnames()
            return (password, True)
    except py7zr.exceptions.PasswordRequired:
        return (password, False)
    except (py7zr.exceptions.Bad7zFile, py7zr.exceptions.DecompressionError):
        return (password, False)
    except (FileNotFoundError, PermissionError, IOError):
        # Проблемы с доступом к файлу
        return (password, False)
    except Exception as e:
        error_msg = str(e).lower()
        if any(keyword in error_msg for keyword in ["password", "wrong", "decrypt", "crc", "invalid"]):
            return (password, False)
        # Для неизвестных ошибок возвращаем False для безопасности
        return (password, False)


class BruteForce7z:
    def __init__(self, archive_path: str, verbose: bool = True, workers: int = None):
        """
        Инициализация брутфорсера
        
        Args:
            archive_path: путь к 7z архиву
            verbose: выводить ли информацию о прогрессе
            workers: количество параллельных процессов (по умолчанию: количество ядер CPU)
        """
        self.archive_path = Path(archive_path)
        if not self.archive_path.exists():
            raise FileNotFoundError(f"Архив не найден: {archive_path}")
        
        self.archive_path_str = str(self.archive_path.absolute())
        self.verbose = verbose
        self.attempts = 0
        self.found_password = None
        self.workers = workers if workers else cpu_count()
        
        if self.verbose:
            print(f"Используется {self.workers} параллельных процессов")

    def test_password(self, password: str) -> bool:
        """
        Проверяет пароль, пытаясь открыть архив (однопоточный режим)
        
        Args:
            password: пароль для проверки
            
        Returns:
            True если пароль правильный, False иначе
        """
        self.attempts += 1
        try:
            with py7zr.SevenZipFile(self.archive_path, mode='r', password=password) as archive:
                archive.getnames()
                return True
        except py7zr.exceptions.PasswordRequired:
            return False
        except (py7zr.exceptions.Bad7zFile, py7zr.exceptions.DecompressionError):
            return False
        except Exception as e:
            error_msg = str(e).lower()
            if any(keyword in error_msg for keyword in ["password", "wrong", "decrypt", "crc", "invalid"]):
                return False
            return False

    def brute_force_from_wordlist(self, wordlist_path: str, use_parallel: bool = True) -> Optional[str]:
        """
        Подбор пароля из словаря
        
        Args:
            wordlist_path: путь к файлу со словарем паролей
            use_parallel: использовать параллельную обработку
            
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
            mode = "параллельный" if use_parallel and self.workers > 1 else "последовательный"
            print(f"Режим: {mode}")
            print("Начинаю подбор пароля...\n")
        
        if use_parallel and self.workers > 1 and len(passwords) > 100:
            return self._brute_force_parallel(passwords)
        else:
            return self._brute_force_sequential(passwords)

    def _brute_force_parallel(self, passwords: List[str]) -> Optional[str]:
        """Параллельная проверка паролей"""
        start_time = time.time()
        last_update = time.time()
        update_interval = 0.5  # Обновлять прогресс каждые 0.5 секунды
        
        # Подготовка задач
        tasks = [(self.archive_path_str, pwd) for pwd in passwords]
        total = len(passwords)
        
        with ProcessPoolExecutor(max_workers=self.workers) as executor:
            # Отправляем все задачи
            future_to_password = {
                executor.submit(test_password_worker, task): task[1] 
                for task in tasks
            }
            
            completed = 0
            found = False
            for future in as_completed(future_to_password):
                if found:
                    break
                    
                completed += 1
                self.attempts = completed  # Обновляем счетчик для KeyboardInterrupt
                
                try:
                    password, is_correct = future.result()
                except Exception:
                    # Игнорируем ошибки в отдельных задачах
                    continue
                
                if is_correct:
                    found = True
                    # Отменяем оставшиеся задачи
                    for f in future_to_password:
                        if not f.done():
                            f.cancel()
                    
                    elapsed = time.time() - start_time
                    if self.verbose:
                        print(f"\n✓ Пароль найден после {completed} попыток!")
                        print(f"Пароль: {password}")
                        print(f"Время: {elapsed:.2f} секунд")
                        print(f"Скорость: {completed/elapsed:.1f} паролей/сек")
                    self.found_password = password
                    return password
                
                # Обновление прогресса
                current_time = time.time()
                if self.verbose and (current_time - last_update) >= update_interval:
                    progress = (completed / total) * 100
                    elapsed = current_time - start_time
                    speed = completed / elapsed if elapsed > 0 else 0
                    print(f"Попытка #{completed}/{total} ({progress:.1f}%) | "
                          f"Скорость: {speed:.1f} пар/сек | "
                          f"Время: {elapsed:.1f}с", end='\r')
                    last_update = current_time
        
        elapsed = time.time() - start_time
        self.attempts = completed  # Финальное обновление счетчика
        if self.verbose:
            print(f"\n✗ Пароль не найден. Проверено {completed} вариантов.")
            print(f"Время: {elapsed:.2f} секунд")
            print(f"Скорость: {completed/elapsed:.1f} паролей/сек")
        return None

    def _brute_force_sequential(self, passwords: List[str]) -> Optional[str]:
        """Последовательная проверка паролей"""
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
                            charset: str = string.ascii_letters + string.digits,
                            use_parallel: bool = True) -> Optional[str]:
        """
        Подбор пароля путем генерации всех возможных комбинаций
        
        Args:
            min_length: минимальная длина пароля
            max_length: максимальная длина пароля
            charset: набор символов для генерации
            use_parallel: использовать параллельную обработку
            
        Returns:
            Найденный пароль или None
        """
        if self.verbose:
            print(f"Генерация паролей длиной от {min_length} до {max_length} символов")
            print(f"Используемый набор символов: {charset[:50]}...")
            total_combinations = sum(len(charset)**i for i in range(min_length, max_length + 1))
            print(f"Всего комбинаций: {total_combinations:,}")
            mode = "параллельный" if use_parallel and self.workers > 1 else "последовательный"
            print(f"Режим: {mode}")
            print("Начинаю подбор пароля...\n")
        
        # Для генерации используем батчинг - генерируем партии паролей
        if use_parallel and self.workers > 1:
            return self._brute_force_generate_parallel(min_length, max_length, charset, total_combinations)
        else:
            return self._brute_force_generate_sequential(min_length, max_length, charset)

    def _brute_force_generate_parallel(self, min_length: int, max_length: int, 
                                      charset: str, total_combinations: int) -> Optional[str]:
        """Параллельная генерация и проверка паролей"""
        start_time = time.time()
        last_update = time.time()
        update_interval = 0.5
        batch_size = 1000  # Размер батча для обработки
        
        completed = 0
        found = False
        
        with ProcessPoolExecutor(max_workers=self.workers) as executor:
            # Генерируем пароли батчами
            batch = []
            futures = set()
            password_gen = self.generate_passwords(min_length, max_length, charset)
            generator_exhausted = False
            
            try:
                while not found:
                    # Генерируем батч паролей, если генератор еще не закончился
                    if not generator_exhausted:
                        try:
                            for _ in range(batch_size):
                                password = next(password_gen)
                                batch.append((self.archive_path_str, password))
                        except StopIteration:
                            # Генератор закончился
                            generator_exhausted = True
                    
                    # Отправляем батч на обработку
                    if batch:
                        for task in batch:
                            futures.add(executor.submit(test_password_worker, task))
                        batch = []
                    
                    # Проверяем завершенные задачи
                    if futures:
                        # Используем неблокирующую проверку завершенных задач
                        done_futures = []
                        for future in list(futures):
                            if future.done():
                                done_futures.append(future)
                        
                        # Если нет завершенных задач, но есть активные, ждем немного
                        if not done_futures and futures:
                            try:
                                # Ждем завершения хотя бы одной задачи с таймаутом
                                future = next(as_completed(futures, timeout=0.1))
                                done_futures = [future]
                            except:
                                # Таймаут - продолжаем генерацию или проверку
                                if generator_exhausted and not batch:
                                    # Если генератор закончился и нет новых задач, ждем завершения всех
                                    continue
                                else:
                                    continue
                        
                        for future in done_futures:
                            if future in futures:
                                futures.remove(future)
                            completed += 1
                            self.attempts = completed  # Обновляем счетчик
                            
                            try:
                                password, is_correct = future.result()
                            except Exception:
                                continue
                            
                            if is_correct:
                                found = True
                                # Отменяем все оставшиеся задачи
                                for f in futures:
                                    if not f.done():
                                        f.cancel()
                                
                                elapsed = time.time() - start_time
                                if self.verbose:
                                    print(f"\n✓ Пароль найден после {completed} попыток!")
                                    print(f"Пароль: {password}")
                                    print(f"Время: {elapsed:.2f} секунд")
                                    print(f"Скорость: {completed/elapsed:.1f} паролей/сек")
                                self.found_password = password
                                return password
                            
                            # Обновление прогресса
                            current_time = time.time()
                            if self.verbose and (current_time - last_update) >= update_interval:
                                progress = (completed / total_combinations) * 100 if total_combinations > 0 else 0
                                elapsed = current_time - start_time
                                speed = completed / elapsed if elapsed > 0 else 0
                                print(f"Попытка #{completed} ({progress:.2f}%) | "
                                      f"Скорость: {speed:.1f} пар/сек | "
                                      f"Время: {elapsed:.1f}с", end='\r')
                                last_update = current_time
                    
                    # Если генератор закончился, нет активных задач и нет батча, выходим
                    if generator_exhausted and not futures and not batch:
                        break
                
                # Обрабатываем оставшиеся задачи
                while futures and not found:
                    done_futures = []
                    for future in list(futures):
                        if future.done():
                            done_futures.append(future)
                    
                    if not done_futures:
                        # Ждем завершения хотя бы одной задачи
                        if futures:
                            try:
                                future = next(as_completed(futures, timeout=0.1))
                                done_futures = [future]
                            except:
                                continue
                    
                    for future in done_futures:
                        if future in futures:
                            futures.remove(future)
                        completed += 1
                        self.attempts = completed
                        
                        try:
                            password, is_correct = future.result()
                        except Exception:
                            continue
                        
                        if is_correct:
                            found = True
                            for f in futures:
                                if not f.done():
                                    f.cancel()
                            
                            elapsed = time.time() - start_time
                            if self.verbose:
                                print(f"\n✓ Пароль найден после {completed} попыток!")
                                print(f"Пароль: {password}")
                                print(f"Время: {elapsed:.2f} секунд")
                                print(f"Скорость: {completed/elapsed:.1f} паролей/сек")
                            self.found_password = password
                            return password
                        
                        current_time = time.time()
                        if self.verbose and (current_time - last_update) >= update_interval:
                            progress = (completed / total_combinations) * 100 if total_combinations > 0 else 0
                            elapsed = current_time - start_time
                            speed = completed / elapsed if elapsed > 0 else 0
                            print(f"Попытка #{completed} ({progress:.2f}%) | "
                                  f"Скорость: {speed:.1f} пар/сек | "
                                  f"Время: {elapsed:.1f}с", end='\r')
                            last_update = current_time
            except KeyboardInterrupt:
                # Отменяем все задачи при прерывании
                for f in futures:
                    if not f.done():
                        f.cancel()
                raise
        
        elapsed = time.time() - start_time
        self.attempts = completed
        if self.verbose:
            print(f"\n✗ Пароль не найден. Проверено {completed} вариантов.")
            print(f"Время: {elapsed:.2f} секунд")
            print(f"Скорость: {completed/elapsed:.1f} паролей/сек")
        return None

    def _brute_force_generate_sequential(self, min_length: int, max_length: int, 
                                        charset: str) -> Optional[str]:
        """Последовательная генерация и проверка паролей"""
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

    def brute_force_custom(self, passwords: list, use_parallel: bool = True) -> Optional[str]:
        """
        Подбор пароля из пользовательского списка
        
        Args:
            passwords: список паролей для проверки
            use_parallel: использовать параллельную обработку
            
        Returns:
            Найденный пароль или None
        """
        if self.verbose:
            print(f"Проверка {len(passwords)} пользовательских паролей...")
            mode = "параллельный" if use_parallel and self.workers > 1 and len(passwords) > 1 else "последовательный"
            print(f"Режим: {mode}\n")
        
        if use_parallel and self.workers > 1 and len(passwords) > 1:
            return self._brute_force_parallel(passwords)
        else:
            return self._brute_force_sequential(passwords)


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

3. Генерация паролей с использованием 8 процессов:
   python bruteforce_7z.py archive.7z --generate --min-length 3 --max-length 5 --workers 8

4. Проверка конкретных паролей:
   python bruteforce_7z.py archive.7z --passwords "password123" "qwerty" "admin"

5. Отключение параллельной обработки:
   python bruteforce_7z.py archive.7z --wordlist passwords.txt --no-parallel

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
    parser.add_argument('--workers', '-j', type=int, default=None,
                       help=f'Количество параллельных процессов (по умолчанию: {cpu_count()})')
    parser.add_argument('--no-parallel', action='store_true',
                       help='Отключить параллельную обработку')
    parser.add_argument('--quiet', '-q', action='store_true',
                       help='Не выводить информацию о прогрессе')
    
    args = parser.parse_args()
    
    try:
        workers = None if args.no_parallel else args.workers
        bf = BruteForce7z(args.archive, verbose=not args.quiet, workers=workers)
        
        use_parallel = not args.no_parallel
        
        if args.wordlist:
            result = bf.brute_force_from_wordlist(args.wordlist, use_parallel=use_parallel)
        elif args.generate:
            result = bf.brute_force_generate(args.min_length, args.max_length, args.charset, use_parallel=use_parallel)
        elif args.passwords:
            result = bf.brute_force_custom(args.passwords, use_parallel=use_parallel)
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
        if 'bf' in locals() and hasattr(bf, 'attempts') and bf.attempts > 0:
            print(f"Проверено {bf.attempts} паролей.")
        sys.exit(130)
    except Exception as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        import traceback
        # Безопасная проверка args.quiet
        quiet = getattr(args, 'quiet', False) if 'args' in locals() else False
        if not quiet:
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
