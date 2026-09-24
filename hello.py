first_name = "Ada"
last_name = "Lovelace"
full_name = first_name + " " + last_name
print("Full name:", full_name)
 
# Using f-strings (formatted string literals)
greeting = f"Hello, {full_name}! Welcome to Python."
print(greeting)
 
# Integer and float variables
age = 25
height = 1.72
print(f"{full_name} is {age} years old and {height}m tall.")
 
# Boolean variables
is_student = True
is_graduated = False
print(f"Is a student: {is_student}")
print(f"Has graduated: {is_graduated}")
 
# Type checking
print(f"Type of first_name: {type(first_name)}")
print(f"Type of age: {type(age)}")
print(f"Type of height: {type(height)}")
print(f"Type of is_student: {type(is_student)}")

